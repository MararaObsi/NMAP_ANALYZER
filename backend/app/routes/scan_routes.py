
from fastapi import APIRouter, UploadFile, File, HTTPException, Request

from app.services.nmap_parser import parse_nmap_xml
from app.services.scan_service import (
    save_scan,
    get_all_scans,
    get_scan_by_id
)


router = APIRouter(
    prefix="/api/scans",
    tags=["Scans"]
)


MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB


@router.post("/upload")
def upload_nmap_report(
    request: Request,
    file: UploadFile = File(...)
):
    """
    Upload, parse, and save an Nmap XML report.
    """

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
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=400,
            detail="The uploaded XML file must use UTF-8 encoding."
        )

    try:
        parsed_result = parse_nmap_xml(xml_content)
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
            filename=file.filename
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


@router.get("/")
def list_scans(request: Request):
    """
    Retrieve recent scan history.
    """

    db = request.app.state.db

    scans = get_all_scans(db)

    return {
        "total_scans": len(scans),
        "scans": scans
    }


@router.get("/{scan_id}")
def retrieve_scan(scan_id: str, request: Request):
    """
    Retrieve a specific scan by its ID.
    """

    db = request.app.state.db

    scan = get_scan_by_id(db, scan_id)

    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Scan not found."
        )

    return scan
