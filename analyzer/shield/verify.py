# SYMPACT - Questions the shield asks before it releases a keyboard
#
#   gate      The code on the screen is typed on the new keyboard itself. The
#             keyboard is captured, so the code never reaches an application.
#   gate or   The confirm key is pressed on a keyboard named as trusted in
#   step-up   the policy. Needed for scanners, and the only way to confirm a
#             held action: a keyboard never confirms itself.
#
# The service reads the keys from the device, so it knows which one answered.

import secrets

from analyzer.service.codes import CODE_DIGITS, new_code
from analyzer.shield.policy import MODIFIERS

GATE, STEP_UP = "gate", "step_up"
GUARD_MS = 500  # ignore a confirm key that was already on its way

DIGITS = {f"KEY_{d}": d for d in "0123456789"}
DIGITS.update({f"KEY_KP{d}": d for d in "0123456789"})


class Prompt:
    def __init__(self, instance, kind, rule, t_ms):
        self.instance = instance
        self.kind = kind
        self.rule = rule
        self.created_ms = t_ms
        self.code = new_code() if kind == GATE else None
        self.typed = ""
        self.attempts = 0


class Verifier:
    def __init__(self):
        self.prompts = {}

    def ask(self, instance, kind, rule, t_ms):
        self.prompts[instance] = Prompt(instance, kind, rule, t_ms)

    def close(self, instance):
        self.prompts.pop(instance, None)

    def typed(self, instance, key, max_attempts):
        """
        One key press from the gated keyboard. Returns "confirmed", "wrong",
        "exhausted" or None. Any other key starts the code again.
        """
        prompt = self.prompts.get(instance)
        if prompt is None or prompt.kind != GATE or key in MODIFIERS:
            return None
        if key not in DIGITS:
            prompt.typed = ""
            return None
        prompt.typed += DIGITS[key]
        if len(prompt.typed) < CODE_DIGITS:
            return None

        typed, prompt.typed = prompt.typed, ""
        if secrets.compare_digest(typed, prompt.code):
            return "confirmed"
        prompt.attempts += 1
        if prompt.attempts >= max_attempts:
            return "exhausted"
        prompt.code = new_code()  # never let an attacker iterate
        return "wrong"

    def confirmed_by(self, trusted_instance, t_ms):
        """
        The confirm key was pressed on a trusted keyboard. Returns the
        instance it confirms. With several questions open it is unclear which
        one the user means, so none is confirmed.
        """
        open_prompts = [p for p in self.prompts.values()
                        if p.instance != trusted_instance]
        if len(open_prompts) != 1:
            return None
        prompt = open_prompts[0]
        if t_ms - prompt.created_ms < GUARD_MS:
            return None
        return prompt.instance
