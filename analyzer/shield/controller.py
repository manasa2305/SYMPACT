# SYMPACT - HID shield controller
#
# Connects the decision engine, the input buffers, the questions and the log.
# It is platform independent: a backend feeds it devices and keys, delivers
# what the sink is given, and blocks a device when told to. Not thread safe;
# the backend calls it from one thread.

from analyzer.shield import engine as st
from analyzer.shield.buffer import DOWN, REPEAT, InputBuffer, KeyEvent
from analyzer.shield.engine import Engine
from analyzer.shield.identity import (
    KNOWN_SAME,
    classify,
    shield_fingerprint,
)
from analyzer.shield.verify import GATE, STEP_UP, Verifier

ACTION_NAMES = {
    st.GATED: "SHIELD_GATED",
    st.PROBATION: "SHIELD_PROBATION",
    st.APPROVED: "SHIELD_ALLOWED",
    st.STEP_UP: "SHIELD_STEP_UP",
    st.BLOCKED: "BLOCKED_SHIELD",
    st.REMOVED: "SHIELD_REMOVED",
}


class Shield:
    def __init__(self, store, sink, log, load_registry, approve=None,
                 revoke=None, block=None):
        """
        sink(key, value)   deliver one key event to applications
        log(action, **f)   append one audit record
        approve(device)    remember a device the user confirmed
        revoke(device)     forget a device that typed at machine speed
        block(device)      switch the device off; returns True if that worked
        """
        self.store = store
        self.engine = Engine(store.policy)
        self.verifier = Verifier()
        self.buffers = {}
        self.sink = sink
        self.log = log
        self.load_registry = load_registry
        self.approve = approve or (lambda device: None)
        self.revoke = revoke or (lambda device: None)
        self.block = block or (lambda device: False)

    @property
    def policy(self):
        return self.engine.policy

    # ----------------------------------------------------------- devices

    def attach(self, instance, device, t_ms, locked=None, others=(),
               capture_ms=None):
        verdict = classify(device, self.load_registry(), others)
        limits = self.policy.limits
        self.buffers[instance] = InputBuffer(
            self.sink, limits["queue_events"], limits["queue_age_ms"])
        decision = self.engine.attach(instance, device, verdict, t_ms, locked)
        self._apply(decision, screen_locked=locked, capture_ms=capture_ms)
        return decision

    def detach(self, instance, t_ms, reason="disconnected"):
        board = self.engine.keyboards.get(instance)
        if board is None:
            return
        self.buffers[instance].discard()
        self.verifier.close(instance)
        decision = self.engine.detach(instance, t_ms, reason)
        self._record(decision, board, behaviour=board.signals.summary())
        del self.buffers[instance]

    # -------------------------------------------------------------- keys

    def key(self, instance, key, value, t_ms):
        board = self.engine.keyboards.get(instance)
        if board is None:
            return
        buffer = self.buffers[instance]
        buffer.pump(t_ms)
        if value != REPEAT:
            answering = board.state == st.GATED and value == DOWN
            decision = self.engine.key(instance, key, value == DOWN, t_ms)
            if decision:
                self._apply(decision)
            if answering and self._code_key(instance, key, t_ms):
                return  # the last digit of a code is never delivered
            if value == DOWN and self._is_trusted(board):
                self.trusted_key(instance, key, t_ms)
        if not buffer.push(KeyEvent(key, value, t_ms)):
            self._apply(self.engine.reject(
                instance, t_ms, "input queue is full",
                len(buffer.queue), buffer.max_events))
            buffer.push(KeyEvent(key, value, t_ms))
        buffer.pump(t_ms)

    def _code_key(self, instance, key, t_ms):
        result = self.verifier.typed(instance, key,
                                     self.policy.limits["code_attempts"])
        if result == "confirmed":
            self._confirm(instance, t_ms, "code typed on this keyboard")
        elif result == "exhausted":
            limit = self.policy.limits["code_attempts"]
            self._apply(self.engine.reject(
                instance, t_ms, "too many wrong codes", limit, limit))
        elif result == "wrong":
            self.log("DENIED_WRONG_CODE", instance=instance,
                     **self._stamp(t_ms))
        return result is not None

    def _is_trusted(self, board):
        return board.state == st.APPROVED \
            and board.verdict.name == KNOWN_SAME \
            and board.verdict.record in self.policy.trusted_keyboards

    def trusted_key(self, instance, key, t_ms):
        """A key press on a keyboard the policy names as trusted."""
        if key != self.policy.confirm_key:
            return
        target = self.verifier.confirmed_by(instance, t_ms)
        if target is not None:
            self._confirm(target, t_ms,
                          "confirm key pressed on a trusted keyboard")

    def note_input(self, t_ms):
        """Activity on a keyboard the shield watches but does not capture."""
        self.engine.note_input(t_ms)

    def resync(self, instance):
        """The kernel dropped events, so key releases may be missing."""
        if instance in self.buffers:
            self.buffers[instance].let_go()
            self.engine.keyboards[instance].signals.down.clear()

    # ----------------------------------------------------------- answers

    def _confirm(self, instance, t_ms, reason):
        self._apply(self.engine.confirm(instance, t_ms, reason))

    def confirm_port(self, port, t_ms, reason):
        """The service approved this device through another channel."""
        for board in list(self.engine.keyboards.values()):
            if board.device.get("port_path") == port \
                    and board.state == st.GATED:
                self._confirm(board.instance, t_ms, reason)

    def reject_port(self, port, t_ms, reason):
        for board in list(self.engine.keyboards.values()):
            if board.device.get("port_path") == port:
                self._apply(self.engine.reject(board.instance, t_ms, reason))

    def tick(self, t_ms):
        for decision in self.engine.tick(t_ms):
            self._apply(decision)
        for instance, buffer in list(self.buffers.items()):
            if buffer.too_old(t_ms):
                self._apply(self.engine.reject(
                    instance, t_ms, "held input is too old", None,
                    buffer.max_age_ms))
            buffer.pump(t_ms)

    def next_due(self):
        times = [b.next_due() for b in self.buffers.values()]
        times += [b.deadline for b in self.engine.keyboards.values()]
        return min((t for t in times if t is not None), default=None)

    def reload_policy(self, t_ms):
        result = self.store.reload()
        if result is None:
            return
        if result["ok"]:
            self.engine.policy = self.store.policy
        self.log("SHIELD_POLICY_LOADED" if result["ok"]
                 else "SHIELD_POLICY_REJECTED",
                 error=result.get("error"),
                 inactive_rules=self.policy.uncalibrated(),
                 **self._stamp(t_ms))

    # ---------------------------------------------------------- internal

    def _apply(self, decision, **extra):
        if decision is None:
            return
        instance, state = decision.instance, decision.state
        board = self.engine.keyboards[instance]
        buffer = self.buffers[instance]
        self.verifier.close(instance)

        if state in (st.GATED, st.STEP_UP):
            buffer.hold()
            self.verifier.ask(instance,
                              GATE if state == st.GATED else STEP_UP,
                              decision.rule, decision.t_ms)
        elif state == st.PROBATION:
            buffer.delay(self.policy.rules["R06"]["delay_ms"])
        elif state == st.APPROVED:
            if decision.previous == st.GATED:
                # Typed before anyone approved it, and it contains the code.
                buffer.drop_held()
                buffer.passthrough()
                self.approve(board.device)
            elif decision.previous == st.STEP_UP:
                buffer.release(decision.t_ms,
                               self.policy.limits["release_interval_ms"])
                buffer.pump(decision.t_ms)
            else:
                buffer.passthrough()
        elif state == st.BLOCKED:
            buffer.discard()
            if decision.rule == "R07":
                self.revoke(board.device)
            extra["switched_off"] = bool(self.block(board.device))
            extra["behaviour"] = board.signals.summary()
        self._record(decision, board, **extra)

    def _stamp(self, t_ms):
        return {"mono_ms": round(t_ms, 1),
                "policy_version": self.policy.version,
                "policy_hash": self.policy.hash}

    def _record(self, decision, board, **extra):
        device = board.device
        # L1 switched the device off; L3 holds or discards its keys here.
        capability = "L1" if extra.get("switched_off") else "L3"
        self.log(
            ACTION_NAMES[decision.state],
            instance=decision.instance,
            vendor_id=device.get("vendor_id"),
            product_id=device.get("product_id"),
            serial=device.get("serial"),
            port_path=device.get("port_path"),
            shield_fingerprint=shield_fingerprint(device),
            identity_verdict=board.verdict.name,
            changed_fields=board.verdict.changed,
            state_from=decision.previous, state=decision.state,
            rule=decision.rule, observed=decision.observed,
            limit=decision.limit, reason=decision.reason,
            enforced=decision.action.name, capability=capability,
            keys=dict(self.buffers[decision.instance].counts),
            **self._stamp(decision.t_ms), **extra)

    def snapshot(self, t_ms):
        """What the service may show. Codes are filtered by the service."""
        timeout = self.policy.limits["prompt_timeout_ms"]
        prompts = []
        for prompt in self.verifier.prompts.values():
            board = self.engine.keyboards[prompt.instance]
            prompts.append({
                "instance": prompt.instance, "kind": prompt.kind,
                "rule": prompt.rule, "code": prompt.code,
                "confirm_key": self.policy.confirm_key,
                "device": dict(board.device),
                "expires_in": max(0, round(
                    (prompt.created_ms + timeout - t_ms) / 1000))})
        return {
            "prompts": prompts,
            "keyboards": [{
                "instance": b.instance, "state": b.state, "rule": b.rule,
                "port_path": b.device.get("port_path"),
                "vendor_id": b.device.get("vendor_id"),
                "product_id": b.device.get("product_id"),
                "product": b.device.get("product"),
                "identity_verdict": b.verdict.name,
                "waiting": self.buffers[b.instance].waiting(),
                "keys": dict(self.buffers[b.instance].counts)}
                for b in self.engine.keyboards.values()],
            "policy_version": self.policy.version,
            "policy_hash": self.policy.hash,
            "inactive_rules": self.policy.uncalibrated(),
            "disabled_rules": self.policy.disabled(),
            "partial_rules": self.policy.partial()}
