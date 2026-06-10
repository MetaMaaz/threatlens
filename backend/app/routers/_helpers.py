from ..engines import scoring
from ..models import IOC
from ..schemas import IOCDetail, IOCOut


def ioc_out(ioc: IOC) -> IOCOut:
    data = IOCOut.model_validate(ioc)
    data.risk_level = scoring.risk_level(ioc.threat_score)
    return data


def ioc_detail(ioc: IOC) -> IOCDetail:
    data = IOCDetail.model_validate(ioc)
    data.risk_level = scoring.risk_level(ioc.threat_score)
    return data
