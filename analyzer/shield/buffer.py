# SYMPACT - Input isolation buffer for one keyboard
#
# Sits between a captured keyboard and the applications: it passes keys on,
# delays them by a fixed budget, holds them until a decision, or discards
# them. Order is always kept. Queued key names exist only in memory and are
# never logged; only counts are.

from collections import deque, namedtuple

from analyzer.shield.policy import MODIFIERS

PASS, DELAY, HOLD, DISCARD = "pass", "delay", "hold", "discard"

UP, DOWN, REPEAT = 0, 1, 2

KeyEvent = namedtuple("KeyEvent", "key value t_ms")


class InputBuffer:
    def __init__(self, sink, max_events, max_age_ms):
        self.sink = sink  # sink(key, value) delivers to applications
        self.max_events = max_events
        self.max_age_ms = max_age_ms
        self.mode = HOLD
        self.delay_ms = 0
        self.queue = deque()  # (due time or None while held, event)
        self.pressed = {}     # delivered presses still down, in order
        self.suspended = []   # modifiers let go because of a hold
        self.counts = {"held": 0, "released": 0, "discarded": 0,
                       "delivered": 0}

    # ------------------------------------------------------------- input

    def push(self, event):
        """Returns False when the queue is full."""
        if self.mode == DISCARD:
            self._count("discarded", event)
            return True
        if self.mode == HOLD and event.value == REPEAT:
            return True
        if len(self.queue) >= self.max_events:
            return False
        if self.mode == HOLD:
            self._count("held", event)
            self.queue.append((None, event))
            return True
        due = event.t_ms + (self.delay_ms if self.mode == DELAY else 0)
        if self.queue:
            due = max(due, self.queue[-1][0])
        self.queue.append((due, event))
        return True

    def pump(self, t_ms):
        """Deliver everything that is due."""
        while self.queue and self.mode in (PASS, DELAY) \
                and self.queue[0][0] <= t_ms:
            self._deliver(self.queue.popleft()[1])

    def next_due(self):
        if self.queue and self.mode in (PASS, DELAY):
            return self.queue[0][0]
        return None

    def too_old(self, t_ms):
        return bool(self.mode == HOLD and self.queue
                    and t_ms - self.queue[0][1].t_ms > self.max_age_ms)

    def waiting(self):
        """Key presses in the queue now."""
        return sum(event.value == DOWN for _, event in self.queue)

    # -------------------------------------------------------- operations

    def passthrough(self):
        self.mode = PASS

    def delay(self, delay_ms):
        self.mode, self.delay_ms = DELAY, delay_ms

    def hold(self):
        """Delayed keys that were not delivered yet are held as well."""
        for _, event in self.queue:
            self._count("held", event)
        self.queue = deque((None, event) for _, event in self.queue)
        self.suspended = [k for k in self.pressed if k in MODIFIERS]
        self.let_go()
        self.mode = HOLD

    def release(self, t_ms, interval_ms=0):
        """Deliver what was held, in order, then pass new keys through."""
        for key in self.suspended:
            self._deliver(KeyEvent(key, DOWN, t_ms), count=False)
        self.suspended = []
        due, queue = t_ms, deque()
        for _, event in self.queue:
            self._count("released", event)
            queue.append((due, event))
            due += interval_ms
        self.queue = queue
        self.mode = PASS

    def drop_held(self):
        for _, event in self.queue:
            self._count("discarded", event)
        self.queue.clear()
        self.suspended = []

    def discard(self):
        self.drop_held()
        self.let_go()
        self.mode = DISCARD

    def let_go(self):
        """Release every delivered key, so nothing stays stuck down."""
        for key in list(self.pressed):
            self.sink(key, UP)
        self.pressed.clear()

    # ---------------------------------------------------------- internal

    def _count(self, name, event):
        if event.value == DOWN:
            self.counts[name] += 1

    def _deliver(self, event, count=True):
        if event.value == DOWN:
            self.pressed[event.key] = True
            if count:
                self.counts["delivered"] += 1
        elif event.key not in self.pressed:
            return  # its press was never delivered
        elif event.value == UP:
            del self.pressed[event.key]
        self.sink(event.key, event.value)
