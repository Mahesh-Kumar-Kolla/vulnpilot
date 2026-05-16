__version__ = "0.1.0"


class VulnPilotError(Exception):
    pass


class NmapNotFoundError(VulnPilotError):
    pass


class ScanError(VulnPilotError):
    pass


class ReconError(VulnPilotError):
    pass


class NVDAPIError(VulnPilotError):
    pass


class ReportError(VulnPilotError):
    pass
