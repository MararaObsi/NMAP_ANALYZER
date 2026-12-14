
from datetime import datetime, timezone

from bson import ObjectId


def save_scan(db, parsed_result: dict, filename: str, owner_id: str):
    """
    Save parsed Nmap scan results into MongoDB.
    """

    hosts = parsed_result.get("hosts", [])

    total_open_ports = sum(
        1
        for host in hosts
        for port in host.get("ports", [])
        if port.get("state") == "open"
    )

    scan_document = {
        "filename": filename,
        "owner_id": owner_id,
        "scan_type": parsed_result.get("scan_type", "nmap"),
        "total_hosts": parsed_result.get("total_hosts", 0),
        "total_open_ports": total_open_ports,
        "hosts": hosts,
        "findings": [],
        "analysis": None,
        "created_at": datetime.now(timezone.utc)
    }

    result = db["scans"].insert_one(scan_document)

    scan_document["_id"] = str(result.inserted_id)

    return scan_document


def get_all_scans(db, owner_id: str, limit: int = 50):
    """
    Retrieve recent scan history without loading all host details.
    """

    scans = db["scans"].find(
        {"owner_id": owner_id},
        {"hosts": 0}
    ).sort("created_at", -1).limit(limit)

    results = []

    for scan in scans:
        scan["_id"] = str(scan["_id"])
        results.append(scan)

    return results


def get_scan_by_id(db, scan_id: str, owner_id: str):
    """
    Retrieve one scan using its MongoDB ObjectId.
    """

    if not ObjectId.is_valid(scan_id):
        return None

    scan = db["scans"].find_one({
        "_id": ObjectId(scan_id), "owner_id": owner_id
    })

    if scan is None:
        return None

    scan["_id"] = str(scan["_id"])

    return scan


def save_analysis(db, scan_id: str, analysis: dict, owner_id: str):
    if not ObjectId.is_valid(scan_id):
        return None
    db["scans"].update_one({"_id": ObjectId(scan_id), "owner_id": owner_id}, {"$set": {
        "findings": analysis.get("findings", []), "analysis": analysis,
        "analyzed_at": datetime.now(timezone.utc),
    }})
    return get_scan_by_id(db, scan_id, owner_id)


def get_scan_document(db, scan_id: str, owner_id: str):
    if not ObjectId.is_valid(scan_id):
        return None
    return db["scans"].find_one({"_id": ObjectId(scan_id), "owner_id": owner_id})
