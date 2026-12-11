
import json
import logging
import boto3
import secrets
import uuid

from datetime import datetime, timezone
from botocore.exceptions import ClientError


dynamodb = boto3.client("dynamodb")
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

GARAGE_ID = "MAIN_GARAGE"


def json_response(status_code, payload, extra_headers=None):
    headers = {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
    }
    if extra_headers:
        headers.update(extra_headers)

    return {
        "statusCode": status_code,
        "headers": headers,
        "body": json.dumps(payload),
    }


def get_capacity():
    try:
        result = dynamodb.get_item(
            TableName="GarageCapacity",
            Key={"garage_id": {"S": GARAGE_ID}},
        )
        item = result.get("Item")
        if not item:
            logger.error("Garage capacity record is missing")
            return json_response(500, {"error": "Capacity configuration unavailable"})

        occupied = int(item["occupied_spaces"]["N"])
        maximum = int(item["max_capacity"]["N"])
        if occupied < 0 or maximum < 0 or occupied > maximum:
            logger.error("Garage capacity record is inconsistent")
            return json_response(500, {"error": "Capacity configuration unavailable"})

        return json_response(200, {
            "occupied": occupied,
            "max": maximum,
            "free": maximum - occupied,
        })
    except Exception:
        logger.exception("Failed to read garage capacity")
        return json_response(500, {"error": "Internal database error"})


def handle_transaction_error(error, direction):
    error_code = error.response.get("Error", {}).get("Code")

    if error_code == "TransactionCanceledException":
        reasons = error.response.get("CancellationReasons") or []

        if len(reasons) >= 2:
            qr_reason = reasons[0] or {}
            capacity_reason = reasons[1] or {}

            if qr_reason.get("Code") == "ConditionalCheckFailed":
                old_item = qr_reason.get("Item")

                if not old_item:
                    return json_response(200, {
                        "access": False,
                        "message": "Access denied: Unknown QR token.",
                    })

                current_state = old_item.get("is_inside", {}).get("S")
                expected_state = "OUT" if direction == "IN" else "IN"
                if direction == "IN" and old_item.get("is_active", {}).get("BOOL") is False:
                    return json_response(200, {
                        "access": False,
                        "message": "Access denied: QR token is inactive.",
                    })

                if current_state in ("IN", "OUT") and current_state != expected_state:
                    return json_response(200, {
                        "access": False,
                        "message": "Access denied: Anti-Passback violation.",
                    })

                logger.error("QR record failed condition without a valid state mismatch")
                return json_response(500, {"error": "Invalid authorization record"})

            if capacity_reason.get("Code") == "ConditionalCheckFailed":
                message = (
                    "Access denied: Garage is full."
                    if direction == "IN"
                    else "Access denied: Garage is empty."
                )
                return json_response(200, {"access": False, "message": message})

    logger.error("DynamoDB transaction failed: %s", error_code)
    return json_response(500, {"error": "Internal database error"})


def authorize(qr_id, direction, request_id=None):
    transaction_options = (
        {"ClientRequestToken": request_id} if request_id is not None else {}
    )

    try:
        if direction == "IN":
            dynamodb.transact_write_items(
                **transaction_options,
                TransactItems=[
                    {
                        "Update": {
                            "TableName": "AuthorizedKeys",
                            "Key": {"qr_id": {"S": qr_id}},
                            "UpdateExpression": "SET is_inside = :new_status",
                            "ConditionExpression": (
                                "is_inside = :old_status AND is_active = :active"
                            ),
                            "ExpressionAttributeValues": {
                                ":new_status": {"S": "IN"},
                                ":old_status": {"S": "OUT"},
                                ":active": {"BOOL": True},
                            },
                            "ReturnValuesOnConditionCheckFailure": "ALL_OLD",
                        }
                    },
                    {
                        "Update": {
                            "TableName": "GarageCapacity",
                            "Key": {"garage_id": {"S": GARAGE_ID}},
                            "UpdateExpression": "ADD occupied_spaces :incr",
                            "ConditionExpression": "occupied_spaces < max_capacity",
                            "ExpressionAttributeValues": {":incr": {"N": "1"}},
                        }
                    },
                ]
            )
            message = "Access granted: Entry registered, space occupied."
        else:
            dynamodb.transact_write_items(
                **transaction_options,
                TransactItems=[
                    {
                        "Update": {
                            "TableName": "AuthorizedKeys",
                            "Key": {"qr_id": {"S": qr_id}},
                            "UpdateExpression": "SET is_inside = :new_status",
                            "ConditionExpression": "is_inside = :old_status",
                            "ExpressionAttributeValues": {
                                ":new_status": {"S": "OUT"},
                                ":old_status": {"S": "IN"},
                            },
                            "ReturnValuesOnConditionCheckFailure": "ALL_OLD",
                        }
                    },
                    {
                        "Update": {
                            "TableName": "GarageCapacity",
                            "Key": {"garage_id": {"S": GARAGE_ID}},
                            "UpdateExpression": "ADD occupied_spaces :decr",
                            "ConditionExpression": "occupied_spaces > :min_capacity",
                            "ExpressionAttributeValues": {
                                ":decr": {"N": "-1"},
                                ":min_capacity": {"N": "0"},
                            },
                        }
                    },
                ]
            )
            message = "Access granted: Exit registered, space vacated."

        return json_response(200, {"access": True, "message": message})

    except ClientError as error:
        return handle_transaction_error(error, direction)
    except Exception:
        logger.exception("Unexpected authorization error")
        return json_response(500, {"error": "Internal server error"})

def create_employee(event):
    try:
        body = json.loads(event.get("body") or "{}")
    except (json.JSONDecodeError, TypeError):
        return json_response(400, {"error": "Invalid JSON body"})

    if not isinstance(body, dict):
        return json_response(400, {"error": "Expected a JSON object"})

    name = body.get("name")

    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 100:
        return json_response(400, {
            "error": "name must contain 1 to 100 characters"
        })

    name = name.strip()
    worker_id = str(uuid.uuid4())
    qr_id = secrets.token_urlsafe(24)
    created_at = datetime.now(timezone.utc).isoformat()

    try:
        dynamodb.put_item(
            TableName="AuthorizedKeys",
            Item={
                "qr_id": {"S": qr_id},
                "worker_id": {"S": worker_id},
                "name": {"S": name},
                "is_active": {"BOOL": True},
                "is_inside": {"S": "OUT"},
                "created_at": {"S": created_at},
            },
            ConditionExpression="attribute_not_exists(qr_id)",
        )
    except ClientError:
        logger.exception("Failed to create employee")
        return json_response(500, {
            "error": "Failed to create employee"
        })

    return json_response(201, {
        "worker_id": worker_id,
        "name": name,
        "qr_id": qr_id,
        "is_active": True,
        "is_inside": "OUT",
        "created_at": created_at,
    })

def list_employees():
    employees = []
    scan_kwargs = {
        "TableName": "AuthorizedKeys"
    }

    try:
        while True:
            response = dynamodb.scan(**scan_kwargs)

            for item in response.get("Items", []):
                employees.append({
                    "worker_id": item.get("worker_id", {}).get("S"),
                    "name": item.get("name", {}).get("S"),
                    "qr_id": item["qr_id"]["S"],
                    "is_active": item.get("is_active", {}).get("BOOL"),
                    "is_inside": item.get("is_inside", {}).get("S"),
                    "created_at": item.get("created_at", {}).get("S")
                })

            last_key = response.get("LastEvaluatedKey")

            if not last_key:
                break

            scan_kwargs["ExclusiveStartKey"] = last_key

        return json_response(200, {
            "employees": employees,
            "count": len(employees)
        })

    except Exception:
        logger.exception("Failed to list employees")
        return json_response(500, {
            "error": "Failed to retrieve employees"
        })

def get_employee(qr_id):
    if not isinstance(qr_id, str) or not qr_id.strip():
        return json_response(400, {"error": "Invalid qr_id"})

    try:
        response = dynamodb.get_item(
            TableName="AuthorizedKeys",
            Key={"qr_id": {"S": qr_id}},
        )
        item = response.get("Item")

        if item is None:
            return json_response(404, {"error": "Employee not found"})

        return json_response(200, {
            "worker_id": item.get("worker_id", {}).get("S"),
            "name": item.get("name", {}).get("S"),
            "qr_id": item["qr_id"]["S"],
            "is_active": item.get("is_active", {}).get("BOOL"),
            "is_inside": item.get("is_inside", {}).get("S"),
            "created_at": item.get("created_at", {}).get("S"),
        })

    except ClientError:
        logger.exception("Failed to retrieve employee")
        return json_response(500, {"error": "Internal database error"})
    except Exception:
        logger.exception("Unexpected error retrieving employee")
        return json_response(500, {"error": "Internal server error"})



def update_employee(qr_id, event):
    if not isinstance(qr_id, str) or not qr_id.strip():
        return json_response(400, {"error": "Invalid qr_id"})

    try:
        body = json.loads(event.get("body") or "{}")
    except (json.JSONDecodeError, TypeError):
        return json_response(400, {"error": "Invalid JSON body"})

    if not isinstance(body, dict) or not body:
        return json_response(400, {"error": "Expected a non-empty JSON object"})

    allowed_fields = {"name", "is_active"}
    if set(body) - allowed_fields:
        return json_response(400, {"error": "Only name and is_active can be updated"})

    if "name" in body:
        if not isinstance(body["name"], str) or not 1 <= len(body["name"].strip()) <= 100:
            return json_response(400, {"error": "name must contain 1 to 100 characters"})

    if "is_active" in body and not isinstance(body["is_active"], bool):
        return json_response(400, {"error": "is_active must be a boolean"})

    names = {}
    values = {}
    changes = []

    if "name" in body:
        names["#name"] = "name"
        values[":name"] = {"S": body["name"].strip()}
        changes.append("#name = :name")

    if "is_active" in body:
        names["#active"] = "is_active"
        values[":active"] = {"BOOL": body["is_active"]}
        changes.append("#active = :active")

    try:
        result = dynamodb.update_item(
            TableName="AuthorizedKeys",
            Key={"qr_id": {"S": qr_id}},
            UpdateExpression="SET " + ", ".join(changes),
            ConditionExpression="attribute_exists(qr_id)",
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
            ReturnValues="ALL_NEW",
        )
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return json_response(404, {"error": "Employee not found"})
        logger.exception("Failed to update employee")
        return json_response(500, {"error": "Internal database error"})

    item = result["Attributes"]
    return json_response(200, {
        "worker_id": item.get("worker_id", {}).get("S"),
        "name": item.get("name", {}).get("S"),
        "qr_id": item["qr_id"]["S"],
        "is_active": item.get("is_active", {}).get("BOOL"),
        "is_inside": item.get("is_inside", {}).get("S"),
        "created_at": item.get("created_at", {}).get("S"),
    })


def delete_employee(qr_id):
    # Soft delete: keep the employee record and access history.
    if not isinstance(qr_id, str) or not qr_id.strip():
        return json_response(400, {"error": "Invalid qr_id"})

    try:
        result = dynamodb.update_item(
            TableName="AuthorizedKeys",
            Key={"qr_id": {"S": qr_id}},
            UpdateExpression="SET #active = :inactive",
            ConditionExpression="attribute_exists(qr_id)",
            ExpressionAttributeNames={"#active": "is_active"},
            ExpressionAttributeValues={":inactive": {"BOOL": False}},
            ReturnValues="ALL_NEW",
        )
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return json_response(404, {"error": "Employee not found"})
        logger.exception("Failed to deactivate employee")
        return json_response(500, {"error": "Internal database error"})

    item = result["Attributes"]
    return json_response(200, {
        "worker_id": item.get("worker_id", {}).get("S"),
        "name": item.get("name", {}).get("S"),
        "qr_id": item["qr_id"]["S"],
        "is_active": item.get("is_active", {}).get("BOOL"),
        "is_inside": item.get("is_inside", {}).get("S"),
        "created_at": item.get("created_at", {}).get("S"),
    })

def lambda_handler(event, context):
    if not isinstance(event, dict):
        return json_response(400, {"error": "Invalid request"})

    method = event.get("httpMethod")
    request_context = event.get("requestContext") or {}
    if not isinstance(request_context, dict):
        request_context = {}

    # REST API proxy events normally include both path and resource.
    # Prefer the configured API resource when it is available.
    path = (
        event.get("resource")
        or request_context.get("resourcePath")
        or event.get("path")
    )
    if isinstance(path, str):
        path = path.rstrip("/") or "/"

    logger.info("Request routing: method=%s path=%s", method, path)

    capacity_path = "/qr-authorization-service"
    employees_path = "/qr-authorization-service/admin/employees"
    employee_detail_path = employees_path + "/{qr_id}"

    if path == employee_detail_path:
        qr_id = (event.get("pathParameters") or {}).get("qr_id")
        if method == "GET":
            return get_employee(qr_id)
        if method == "PATCH":
            return update_employee(qr_id, event)
        if method == "DELETE":
            return delete_employee(qr_id)
        return json_response(405, {"error": "Method not allowed"}, {"Allow": "GET, PATCH, DELETE"})

    if path == employees_path:
        if method == "POST":
            return create_employee(event)
        if method == "GET":
            return list_employees()
        return json_response(405, {"error": "Method not allowed"}, {"Allow": "GET, POST"})

    if path != capacity_path:
        return json_response(404, {"error": "Unknown API path"})

    if method == "GET":
        return get_capacity()

    if method != "POST":
        return json_response(405, {"error": "Method not allowed"}, {"Allow": "GET, POST"})

    raw_body = event.get("body")
    try:
        body = json.loads(raw_body) if isinstance(raw_body, str) else raw_body
    except (json.JSONDecodeError, TypeError):
        return json_response(400, {"error": "Request body must be a valid JSON object"})

    if not isinstance(body, dict):
        return json_response(400, {"error": "Request body must be a valid JSON object"})

    qr_id = body.get("qr_id")
    direction = body.get("direction")

    if not isinstance(qr_id, str) or not qr_id.strip():
        return json_response(400, {"error": "qr_id must be a non-empty string"})

    if not isinstance(direction, str) or direction not in ("IN", "OUT"):
        return json_response(400, {"error": "direction must be IN or OUT"})

    request_id = body.get("request_id")
    if request_id is not None:
        try:
            parsed_id = uuid.UUID(request_id) if isinstance(request_id, str) else None
        except (ValueError, AttributeError):
            parsed_id = None

        if parsed_id is None or parsed_id.version != 4 or str(parsed_id) != request_id:
            return json_response(400, {"error": "request_id must be a UUIDv4 string"})

    return authorize(qr_id, direction, request_id)
