
# SYMPACT - Enforcer interface


class EnforcementError(Exception):
    pass


class Enforcer:
    """
    bootstrap(devices)  trust what is attached now, then turn on blocking
    allow(device)       admit one approved device (and its interfaces)
    revoke(device)      remove an approval (takes effect on next plug-in)
    contain(device)     last resort for a device that slipped past the gate
    recover()           break-glass: turn blocking off entirely
    status()            dict describing the current state
    """

    name = "base"

    def __init__(self, dry_run=False):
        self.dry_run = dry_run
        self.actions = []  # human-readable log of what was (or would be) done

    def _do(self, description, func, *args):
        self.actions.append(("DRY-RUN " if self.dry_run else "") + description)
        if not self.dry_run:
            return func(*args)
        return None

    def bootstrap(self, devices):
        raise NotImplementedError

    def allow(self, device):
        raise NotImplementedError

    def revoke(self, device):
        raise NotImplementedError

    def contain(self, device):
        raise NotImplementedError

    def recover(self):
        raise NotImplementedError

    def status(self):
        raise NotImplementedError
