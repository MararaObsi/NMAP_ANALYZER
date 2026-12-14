from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from app.routes.auth_routes import get_user_id
from app.services.domain_recon import find_subdomains, resolve_hostname

router = APIRouter(prefix="/api/recon", tags=["Domain Reconnaissance"])


class DomainRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=253)
    authorized: bool = False


@router.post("/resolve")
def dns_resolve(payload: DomainRequest, request: Request):
    get_user_id(request)
    try:
        return resolve_hostname(payload.domain)
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error))
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error))
    except RuntimeError as error:
        raise HTTPException(status_code=502, detail=str(error))


@router.post("/subdomains")
def discover_subdomains(payload: DomainRequest, request: Request):
    get_user_id(request)
    if not payload.authorized:
        raise HTTPException(status_code=403, detail="Confirm that you own or are authorized to assess this domain.")
    try:
        return find_subdomains(payload.domain)
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error))
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error))
    except RuntimeError as error:
        raise HTTPException(status_code=502, detail=str(error))
