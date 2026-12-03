import boto3
import json
import os
from botocore.exceptions import ClientError


def parse_function_arns(value):
    """Return the function ARNs in an /aria/lambda/<zip> parameter value (comma-separated)."""
    return [arn.strip() for arn in value.split(',') if arn.strip()]


def lambda_handler(event, context):
    try:
        # Get S3 bucket and key from the event
        bucket = event['detail']['bucket']['name']
        key = event['detail']['object']['key']

        # Remove .zip extension to get SSM parameter name
        parameter_name = "/aria/lambda/" + os.path.splitext(key)[0]
        
        # Initialize AWS clients
        ssm = boto3.client('ssm')
        lambda_client = boto3.client('lambda')
        s3 = boto3.client('s3')
        
        # Get the Lambda ARNs from Parameter Store using the S3 object key as parameter name.
        # One zip can back several functions (accessanalyzerpoller.zip is the poller and
        # the unused-access dispatcher and worker), so the value is a comma-separated
        # list of ARNs. A single ARN is a one-item list.
        try:
            parameter = ssm.get_parameter(
                Name=parameter_name,
                WithDecryption=True
            )
            target_lambda_arns = parse_function_arns(parameter['Parameter']['Value'])
        except ClientError as e:
            print(f"Error getting parameter {key}: {str(e)}")
            raise

        # Update each function's code. A failure on one function does not stop
        # the others from being updated; any failure is reported in the result.
        updated, failed = [], []
        for target_lambda_arn in target_lambda_arns:
            try:
                response = lambda_client.update_function_code(
                    FunctionName=target_lambda_arn,
                    S3Bucket=bucket,
                    S3Key=key,
                    Publish=True  # Create new version
                )
                print(f"Successfully updated Lambda function: {target_lambda_arn}")
                print(f"New version: {response['Version']}")
                updated.append({'functionArn': target_lambda_arn, 'version': response['Version']})
            except ClientError as e:
                print(f"Error updating Lambda function {target_lambda_arn}: {str(e)}")
                failed.append({'functionArn': target_lambda_arn, 'error': str(e)})

        succeeded = bool(updated) and not failed
        return {
            'statusCode': 200 if succeeded else 500,
            'body': json.dumps({
                'message': ('Lambda function code updated successfully' if succeeded
                            else 'Lambda function code update failed'),
                'updated': updated,
                'failed': failed
            })
        }

    except Exception as e:
        print(f"Error: {str(e)}")
        return {
            'statusCode': 500,
            'body': json.dumps({
                'message': f'Error occurred: {str(e)}'
            })
        }
