import json
import boto3
from botocore.exceptions import ClientError

dynamodb = boto3.client('dynamodb')

def lambda_handler(event, context):
    if "qr_id" not in str(event) and "direction" not in str(event):
        try:
            res = dynamodb.get_item(
                TableName='GarageCapacity',
                Key={'garage_id': {'S': '1'}}
            )
            item = res.get('Item', {})
            occupied = int(item.get('occupied_spaces', {}).get('N', 0))
            max_cap = int(item.get('max_capacity', {}).get('N', 3))
            free_spaces = max_cap - occupied

            return {
                'statusCode': 200,
                'headers': {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                'body': json.dumps({
                    'occupied': occupied,
                    'max': max_cap,
                    'free': free_spaces
                })
            }
        except Exception as e:
            return {
                'statusCode': 500,
                'headers': {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                'body': json.dumps({'error': str(e)})
            }

    try:
        body = json.loads(event.get('body', '{}'))
        qr_id = body.get('qr_id')
        direction = body.get('direction')
        
        if not qr_id or not direction:
            return {
                'statusCode': 400,
                'headers': {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                'body': json.dumps({'error': 'Missing qr_id or direction in request'})
            }
            
        if direction not in ['IN', 'OUT']:
            return {
                'statusCode': 400,
                'headers': {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                'body': json.dumps({'error': 'Invalid direction. Allowed values are IN or OUT'})
            }

        if direction == 'IN':
            response = dynamodb.transact_write_items(
                TransactItems=[
                    {
                        'Update': {
                            'TableName': 'AuthorizedKeys',
                            'Key': {'qr_id': {'S': qr_id}},
                            'UpdateExpression': 'SET is_inside = :new_status',
                            'ConditionExpression': 'is_inside = :old_status',
                            'ExpressionAttributeValues': {
                                ':new_status': {'S': 'IN'},
                                ':old_status': {'S': 'OUT'}
                            }
                        }
                    },
                    {
                        'Update': {
                            'TableName': 'GarageCapacity',
                            'Key': {'garage_id': {'S': '1'}},
                            'UpdateExpression': 'ADD occupied_spaces :incr',
                            'ConditionExpression': 'occupied_spaces < :max_capacity',
                            'ExpressionAttributeValues': {
                                ':incr': {'N': '1'},
                                ':max_capacity': {'N': '3'}
                            }
                        }
                    }
                ]
            )
            msg = 'Access granted: Entry registered, space occupied.'

        else:
            response = dynamodb.transact_write_items(
                TransactItems=[
                    {
                        'Update': {
                            'TableName': 'AuthorizedKeys',
                            'Key': {'qr_id': {'S': qr_id}},
                            'UpdateExpression': 'SET is_inside = :new_status',
                            'ConditionExpression': 'is_inside = :old_status',
                            'ExpressionAttributeValues': {
                                ':new_status': {'S': 'OUT'},
                                ':old_status': {'S': 'IN'}
                            }
                        }
                    },
                    {
                        'Update': {
                            'TableName': 'GarageCapacity',
                            'Key': {'garage_id': {'S': '1'}},
                            'UpdateExpression': 'ADD occupied_spaces :decr',
                            'ConditionExpression': 'occupied_spaces > :min_capacity',
                            'ExpressionAttributeValues': {
                                ':decr': {'N': '-1'},
                                ':min_capacity': {'N': '0'}
                            }
                        }
                    }
                ]
            )
            msg = 'Access granted: Exit registered, space vacated.'

        return {
            'statusCode': 200,
            'headers': {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*'
            },
            'body': json.dumps({'access': True, 'message': msg})
        }

    except ClientError as e:
        error_code = e.response['Error']['Code']
        if error_code == 'TransactionCanceledException':
            reasons = e.response['CancellationReasons']
            
            if reasons[0]['Code'] == 'ConditionalCheckFailed':
                msg = f"Access denied: Anti-Passback violation! Direction {direction} mismatches database state."
            elif reasons[1]['Code'] == 'ConditionalCheckFailed':
                msg = "Access denied: Garage is either full (on entry) or empty (on exit)!"
            else:
                msg = "Access denied: Transaction condition failed."
        else:
            msg = f"Database error: {e}"
            
        return {
            'statusCode': 200,
            'headers': {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*'
            },
            'body': json.dumps({'access': False, 'message': msg})
        }