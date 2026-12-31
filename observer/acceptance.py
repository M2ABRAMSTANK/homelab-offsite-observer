"""First-cycle acceptance is stricter than ordinary outage monitoring."""
from .state import KEYS


def accepted(report):
    if type(report) is not dict:
        return False
    for key, expected in (('schema', 1), ('spool_events', 0), ('spool_dropped', 0)):
        if type(report.get(key)) is not int or report[key] != expected:
            return False
    outcomes = report.get('outcomes')
    incidents = report.get('incidents')
    return (report.get('clock_trusted') is True and report.get('provider_heartbeat') is True
            and type(outcomes) is dict and set(outcomes) == {'wan_edge', 'edge_exposure', 'private_queue'}
            and outcomes['wan_edge'] is True and outcomes['edge_exposure'] is True
            and (outcomes['private_queue'] is None or outcomes['private_queue'] is True)
            and type(incidents) is dict and set(incidents) == set(KEYS)
            and all(value is False for value in incidents.values()))
