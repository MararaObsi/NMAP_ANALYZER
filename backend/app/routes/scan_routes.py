
from fastapi import APIRouter, UploadFile, File, HTTPException, Request, Response
from pydantic import BaseModel

from app.services.nmap_parser import parse_nmap_xml
from app.services.nmap_scanner import run_nmap_scan

from app.services.scan_service import (
    save_scan,
    get_all_scans,
    get_scan_by_id,
    get_scan_document,
    save_analysis,
)
from app.services.security_analyzer import analyze_scan
from app.services.intelligence import enrich_cves, explain_with_ai
from app.services.report_service import build_pdf
from app.routes.auth_routes import get_user_id


router = APIRouter(
    prefix="/api/scans",
    tags=["Scans"]
)


MAX_FILE_SIZE = 10 * 1024 * 1024


class LiveScanRequest(BaseModel):
    target: str
    authorized: bool = False


class ScanQuestion(BaseModel):
    question: str


@router.post("/upload")
def upload_nmap_report(
    request: Request,
    file: UploadFile = File(...)
):
    """Upload, parse, and save an Nmap XML report."""
    owner_id = get_user_id(request)

    if not file.filename or not file.filename.lower().endswith(".xml"):
        raise HTTPException(
            status_code=400,
            detail="Please upload an XML file."
        )

    content = file.file.read(MAX_FILE_SIZE + 1)

    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="File is too large. Maximum size is 10 MB."
        )

    try:
        xml_content = content.decode("utf-8-sig")
        parsed_result = parse_nmap_xml(xml_content)

    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="The uploaded XML file must use UTF-8 encoding."
        )

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    try:
        db = request.app.state.db

        saved_scan = save_scan(
            db=db,
            parsed_result=parsed_result,
            filename=file.filename,
            owner_id=owner_id
        )

        return {
            "message": "Nmap report uploaded and saved successfully.",
            "scan": saved_scan
        }

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Could not save scan results to the database."
        )


@router.post("/live")
def start_live_scan(
    payload: LiveScanRequest,
    request: Request
):
    """Run an authorized live Nmap scan and save its results."""
    owner_id = get_user_id(request)

    if not payload.authorized:
        raise HTTPException(status_code=403, detail="Confirm that you own or are authorized to assess this target.")

    try:
        xml_output = run_nmap_scan(payload.target)

        parsed_result = parse_nmap_xml(xml_output)

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except RuntimeError as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )

    try:
        db = request.app.state.db

        saved_scan = save_scan(
            db=db,
            parsed_result=parsed_result,
            filename=f"live-scan-{payload.target}",
            owner_id=owner_id
        )

        return {
            "message": "Live Nmap scan completed and saved successfully.",
            "scan": saved_scan
        }

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Could not save live scan results."
        )


@router.get("/")
def list_scans(request: Request):
    """Retrieve recent scan history."""

    db = request.app.state.db
    scans = get_all_scans(db, get_user_id(request))

    return {
        "total_scans": len(scans),
        "scans": scans
    }


@router.get("/{scan_id}")
def retrieve_scan(scan_id: str, request: Request):
    """Retrieve one scan by its MongoDB ID."""

    db = request.app.state.db
    scan = get_scan_by_id(db, scan_id, get_user_id(request))

    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Scan not found."
        )

    return scan


@router.post("/{scan_id}/analyze")
def analyze_saved_scan(scan_id: str, request: Request):
    owner_id = get_user_id(request)
    db = request.app.state.db
    scan = get_scan_document(db, scan_id, owner_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    analysis = analyze_scan(scan)
    analysis["findings"] = enrich_cves(analysis["findings"])
    saved = save_analysis(db, scan_id, analysis, owner_id)
    return {"message": "Security analysis completed.", "scan": saved}


@router.post("/{scan_id}/explain")
def explain_scan(scan_id: str, request: Request):
    owner_id = get_user_id(request)
    scan = get_scan_document(request.app.state.db, scan_id, owner_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    analysis = scan.get("analysis") or analyze_scan(scan)
    try:
        explanation = explain_with_ai(scan, analysis)
    except RuntimeError as error:
        raise HTTPException(status_code=503, detail=str(error))
    except Exception:
        raise HTTPException(status_code=502, detail="AI explanation service is unavailable.")
    from bson import ObjectId
    request.app.state.db["scans"].update_one({"_id": ObjectId(scan_id)}, {"$set": {"ai_explanation": explanation}})
    return {"explanation": explanation}


@router.post("/{scan_id}/ask")
def ask_about_scan(scan_id: str, payload: ScanQuestion, request: Request):
    owner_id = get_user_id(request)
    scan = get_scan_document(request.app.state.db, scan_id, owner_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if not payload.question.strip() or len(payload.question) > 1000:
        raise HTTPException(status_code=422, detail="Enter a question up to 1,000 characters.")
    analysis = scan.get("analysis") or analyze_scan(scan)
    try:
        answer = explain_with_ai(scan, analysis, payload.question.strip())
    except RuntimeError as error:
        raise HTTPException(status_code=503, detail=str(error))
    except Exception:
        raise HTTPException(status_code=502, detail="AI question service is unavailable.")
    return {"answer": answer}


@router.get("/{scan_id}/report.pdf")
def download_report(scan_id: str, request: Request):
    scan = get_scan_by_id(request.app.state.db, scan_id, get_user_id(request))
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    try:
        content = build_pdf(scan)
    except Exception:
        raise HTTPException(status_code=500, detail="Could not generate the PDF report.")
    return Response(content, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="nmap-report-{scan_id}.pdf"'})


@router.get("/compare/{first_id}/{second_id}")
def compare_scans(first_id: str, second_id: str, request: Request):
    owner_id = get_user_id(request)
    first = get_scan_by_id(request.app.state.db, first_id, owner_id)
    second = get_scan_by_id(request.app.state.db, second_id, owner_id)
    if not first or not second:
        raise HTTPException(status_code=404, detail="One or both scans were not found.")
    def inventory(scan):
        return {(host.get("ip_address"), port.get("protocol"), port.get("port"), port.get("service"))
                for host in scan.get("hosts", []) for port in host.get("ports", []) if port.get("state") == "open"}
    old, new = inventory(first), inventory(second)
    def finding_inventory(scan):
        return {(item.get("category"), item.get("title"), item.get("evidence", {}).get("host"), item.get("evidence", {}).get("port"), item.get("severity"))
                for item in scan.get("findings", [])}
    old_findings, new_findings = finding_inventory(first), finding_inventory(second)
    return {"first_scan_id": first_id, "second_scan_id": second_id,
            "added_services": [dict(host=h, protocol=p, port=n, service=s) for h,p,n,s in sorted(new-old, key=str)],
            "removed_services": [dict(host=h, protocol=p, port=n, service=s) for h,p,n,s in sorted(old-new, key=str)],
            "added_findings": [dict(category=c, title=t, host=h, port=p, severity=s) for c,t,h,p,s in sorted(new_findings-old_findings, key=str)],
            "removed_findings": [dict(category=c, title=t, host=h, port=p, severity=s) for c,t,h,p,s in sorted(old_findings-new_findings, key=str)]}
