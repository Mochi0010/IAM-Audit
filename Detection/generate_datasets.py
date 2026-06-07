import csv
import os
import random
import sys
from collections import defaultdict

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CATALOG_PATH = os.path.join(SCRIPT_DIR, "Test", "aws_roles_list.csv")
OUTPUT_DIR = os.path.join(SCRIPT_DIR, "Datasets")

SERVICE_ACTIONS = {
    "s3": {
        "read": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation", "s3:ListAllMyBuckets", "s3:GetBucketPolicy", "s3:GetObjectVersion"],
        "write": ["s3:PutObject", "s3:DeleteObject", "s3:DeleteBucket", "s3:PutBucketPolicy", "s3:CreateBucket"],
    },
    "ec2": {
        "read": ["ec2:DescribeInstances", "ec2:DescribeSecurityGroups", "ec2:DescribeVpcs", "ec2:DescribeSubnets", "ec2:DescribeImages", "ec2:DescribeVolumes"],
        "write": ["ec2:RunInstances", "ec2:TerminateInstances", "ec2:CreateSecurityGroup", "ec2:AuthorizeSecurityGroupIngress", "ec2:StopInstances"],
    },
    "iam": {
        "read": ["iam:ListUsers", "iam:ListRoles", "iam:GetPolicy", "iam:ListPolicies", "iam:GetUser", "iam:ListGroupsForUser"],
        "write": ["iam:CreateUser", "iam:DeleteUser", "iam:AttachUserPolicy", "iam:DetachUserPolicy", "iam:CreateRole", "iam:PassRole", "iam:PutRolePolicy"],
    },
    "rds": {
        "read": ["rds:DescribeDBInstances", "rds:DescribeDBClusters", "rds:ListTagsForResource", "rds:DescribeDBSnapshots"],
        "write": ["rds:CreateDBInstance", "rds:DeleteDBInstance", "rds:ModifyDBInstance", "rds:CreateDBSnapshot"],
    },
    "lambda": {
        "read": ["lambda:ListFunctions", "lambda:GetFunction", "lambda:GetPolicy", "lambda:ListLayers", "lambda:GetFunctionConfiguration"],
        "write": ["lambda:CreateFunction", "lambda:DeleteFunction", "lambda:UpdateFunctionCode", "lambda:InvokeFunction"],
    },
    "dynamodb": {
        "read": ["dynamodb:DescribeTable", "dynamodb:ListTables", "dynamodb:GetItem", "dynamodb:Scan", "dynamodb:Query"],
        "write": ["dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:UpdateItem", "dynamodb:CreateTable", "dynamodb:DeleteTable"],
    },
    "sqs": {
        "read": ["sqs:GetQueueAttributes", "sqs:ListQueues", "sqs:GetQueueUrl", "sqs:ReceiveMessage"],
        "write": ["sqs:SendMessage", "sqs:DeleteMessage", "sqs:CreateQueue", "sqs:DeleteQueue", "sqs:PurgeQueue"],
    },
    "sns": {
        "read": ["sns:ListTopics", "sns:GetTopicAttributes", "sns:ListSubscriptions", "sns:GetSubscriptionAttributes"],
        "write": ["sns:CreateTopic", "sns:DeleteTopic", "sns:Publish", "sns:Subscribe"],
    },
    "cloudwatch": {
        "read": ["cloudwatch:GetMetricData", "cloudwatch:ListMetrics", "cloudwatch:DescribeAlarms", "cloudwatch:GetMetricStatistics"],
        "write": ["cloudwatch:PutMetricData", "cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms"],
    },
    "cloudtrail": {
        "read": ["cloudtrail:LookupEvents", "cloudtrail:GetTrailStatus", "cloudtrail:DescribeTrails", "cloudtrail:GetEventSelectors"],
        "write": ["cloudtrail:CreateTrail", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:StopLogging"],
    },
    "sts": {
        "read": ["sts:GetCallerIdentity", "sts:GetSessionToken"],
        "write": ["sts:AssumeRole", "sts:AssumeRoleWithSAML", "sts:AssumeRoleWithWebIdentity"],
    },
    "cloudformation": {
        "read": ["cloudformation:ListStacks", "cloudformation:DescribeStacks", "cloudformation:GetTemplate", "cloudformation:ListStackResources"],
        "write": ["cloudformation:CreateStack", "cloudformation:DeleteStack", "cloudformation:UpdateStack"],
    },
    "ecs": {
        "read": ["ecs:ListClusters", "ecs:DescribeClusters", "ecs:ListTasks", "ecs:DescribeTasks", "ecs:ListServices"],
        "write": ["ecs:CreateCluster", "ecs:DeleteCluster", "ecs:RunTask", "ecs:StopTask", "ecs:CreateService"],
    },
    "eks": {
        "read": ["eks:ListClusters", "eks:DescribeCluster", "eks:ListNodegroups", "eks:DescribeNodegroup"],
        "write": ["eks:CreateCluster", "eks:DeleteCluster", "eks:CreateNodegroup", "eks:UpdateClusterConfig"],
    },
    "kms": {
        "read": ["kms:ListKeys", "kms:DescribeKey", "kms:ListAliases", "kms:GetKeyPolicy"],
        "write": ["kms:CreateKey", "kms:Encrypt", "kms:Decrypt", "kms:DisableKey", "kms:ScheduleKeyDeletion"],
    },
    "secretsmanager": {
        "read": ["secretsmanager:ListSecrets", "secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue"],
        "write": ["secretsmanager:CreateSecret", "secretsmanager:DeleteSecret", "secretsmanager:UpdateSecret", "secretsmanager:PutSecretValue"],
    },
    "config": {
        "read": ["config:DescribeConfigRules", "config:GetComplianceSummary", "config:DescribeComplianceByResource"],
        "write": ["config:PutConfigRule", "config:DeleteConfigRule", "config:StartConfigRulesEvaluation"],
    },
    "guardduty": {
        "read": ["guardduty:ListDetectors", "guardduty:GetFindings", "guardduty:ListFindings"],
        "write": ["guardduty:CreateDetector", "guardduty:DeleteDetector", "guardduty:UpdateDetector"],
    },
    "redshift": {
        "read": ["redshift:DescribeClusters", "redshift:DescribeClusterSnapshots", "redshift:DescribeClusterSubnetGroups"],
        "write": ["redshift:CreateCluster", "redshift:DeleteCluster", "redshift:ModifyCluster"],
    },
    "elasticfilesystem": {
        "read": ["elasticfilesystem:DescribeFileSystems", "elasticfilesystem:DescribeMountTargets"],
        "write": ["elasticfilesystem:CreateFileSystem", "elasticfilesystem:DeleteFileSystem"],
    },
    "kinesis": {
        "read": ["kinesis:ListStreams", "kinesis:DescribeStream", "kinesis:GetRecords", "kinesis:GetShardIterator"],
        "write": ["kinesis:CreateStream", "kinesis:DeleteStream", "kinesis:PutRecord"],
    },
    "glue": {
        "read": ["glue:GetDatabase", "glue:GetTable", "glue:GetCrawler", "glue:GetJobs"],
        "write": ["glue:CreateDatabase", "glue:CreateCrawler", "glue:StartCrawler", "glue:DeleteDatabase"],
    },
    "athena": {
        "read": ["athena:GetQueryExecution", "athena:ListQueryExecutions", "athena:GetWorkGroup"],
        "write": ["athena:StartQueryExecution", "athena:StopQueryExecution", "athena:CreateWorkGroup"],
    },
    "ssm": {
        "read": ["ssm:DescribeInstanceInformation", "ssm:ListDocuments", "ssm:GetParameter", "ssm:DescribeParameters"],
        "write": ["ssm:SendCommand", "ssm:PutParameter", "ssm:DeleteParameter", "ssm:StartSession"],
    },
    "waf": {
        "read": ["waf:ListWebACLs", "waf:GetWebACL", "waf:ListRules"],
        "write": ["waf:CreateWebACL", "waf:DeleteWebACL", "waf:UpdateWebACL"],
    },
    "route53": {
        "read": ["route53:ListHostedZones", "route53:GetHostedZone", "route53:ListResourceRecordSets"],
        "write": ["route53:CreateHostedZone", "route53:DeleteHostedZone", "route53:ChangeResourceRecordSets"],
    },
    "codecommit": {
        "read": ["codecommit:ListRepositories", "codecommit:GetRepository", "codecommit:GetBranch"],
        "write": ["codecommit:CreateRepository", "codecommit:DeleteRepository", "codecommit:CreateBranch"],
    },
    "codedeploy": {
        "read": ["codedeploy:ListApplications", "codedeploy:GetApplication", "codedeploy:ListDeployments"],
        "write": ["codedeploy:CreateApplication", "codedeploy:CreateDeployment", "codedeploy:DeleteApplication"],
    },
    "codebuild": {
        "read": ["codebuild:ListProjects", "codebuild:BatchGetProjects", "codebuild:ListBuilds"],
        "write": ["codebuild:CreateProject", "codebuild:DeleteProject", "codebuild:StartBuild"],
    },
    "codepipeline": {
        "read": ["codepipeline:ListPipelines", "codepipeline:GetPipeline", "codepipeline:GetPipelineState"],
        "write": ["codepipeline:CreatePipeline", "codepipeline:DeletePipeline", "codepipeline:StartPipelineExecution"],
    },
    "sagemaker": {
        "read": ["sagemaker:ListNotebookInstances", "sagemaker:DescribeNotebookInstance", "sagemaker:ListModels"],
        "write": ["sagemaker:CreateNotebookInstance", "sagemaker:DeleteNotebookInstance", "sagemaker:CreateModel"],
    },
    "inspector": {
        "read": ["inspector:ListFindings", "inspector:DescribeFindings", "inspector:ListAssessmentRuns"],
        "write": ["inspector:CreateAssessmentTarget", "inspector:StartAssessmentRun", "inspector:DeleteAssessmentTarget"],
    },
    "elasticloadbalancing": {
        "read": ["elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeTargetGroups"],
        "write": ["elasticloadbalancing:CreateLoadBalancer", "elasticloadbalancing:DeleteLoadBalancer"],
    },
    "autoscaling": {
        "read": ["autoscaling:DescribeAutoScalingGroups", "autoscaling:DescribeLaunchConfigurations"],
        "write": ["autoscaling:CreateAutoScalingGroup", "autoscaling:DeleteAutoScalingGroup", "autoscaling:UpdateAutoScalingGroup"],
    },
    "docdb": {
        "read": ["docdb:DescribeDBClusters", "docdb:DescribeDBInstances"],
        "write": ["docdb:CreateDBCluster", "docdb:DeleteDBCluster", "docdb:ModifyDBCluster"],
    },
    "neptune": {
        "read": ["neptune:DescribeDBClusters", "neptune:DescribeDBInstances"],
        "write": ["neptune:CreateDBCluster", "neptune:DeleteDBCluster"],
    },
    "rekognition": {
        "read": ["rekognition:DetectFaces", "rekognition:DetectLabels", "rekognition:CompareFaces"],
        "write": ["rekognition:CreateCollection", "rekognition:DeleteCollection", "rekognition:IndexFaces"],
    },
    "translate": {
        "read": ["translate:TranslateText", "translate:ListTerminologies"],
        "write": ["translate:ImportTerminology", "translate:DeleteTerminology"],
    },
    "comprehend": {
        "read": ["comprehend:DetectSentiment", "comprehend:DetectEntities", "comprehend:DetectKeyPhrases"],
        "write": ["comprehend:StartEntitiesDetectionJob", "comprehend:CreateDocumentClassifier"],
    },
    "polly": {
        "read": ["polly:DescribeVoices", "polly:SynthesizeSpeech", "polly:ListSpeechSynthesisTasks"],
        "write": ["polly:StartSpeechSynthesisTask", "polly:PutLexicon", "polly:DeleteLexicon"],
    },
}

POLICY_SERVICE_MAP = {
    "S3": "s3", "EC2": "ec2", "IAM": "iam", "RDS": "rds", "Lambda": "lambda",
    "DynamoDB": "dynamodb", "SQS": "sqs", "SNS": "sns", "CloudWatch": "cloudwatch",
    "CloudTrail": "cloudtrail", "STS": "sts", "CloudFormation": "cloudformation",
    "ECS": "ecs", "EKS": "eks", "KMS": "kms", "SecretsManager": "secretsmanager",
    "Config": "config", "GuardDuty": "guardduty", "Redshift": "redshift",
    "ElasticFileSystem": "elasticfilesystem", "Kinesis": "kinesis", "Glue": "glue",
    "Athena": "athena", "SSM": "ssm", "WAF": "waf", "Route53": "route53",
    "CodeCommit": "codecommit", "CodeDeploy": "codedeploy", "CodeBuild": "codebuild",
    "CodePipeline": "codepipeline", "SageMaker": "sagemaker", "Inspector": "inspector",
    "ElasticLoadBalancing": "elasticloadbalancing", "AutoScaling": "autoscaling",
    "DocDB": "docdb", "Neptune": "neptune", "Rekognition": "rekognition",
    "Translate": "translate", "Comprehend": "comprehend", "Polly": "polly",
    "Glacier": "s3", "ElasticBeanstalk": "ec2", "OpsWorks": "ec2",
    "DirectConnect": "ec2", "VPC": "ec2", "Elastic": "ec2",
    "Batch": "ecs", "StepFunctions": "lambda", "AppSync": "lambda",
    "IoT": "config", "Forecast": "sagemaker", "Lex": "comprehend",
    "Transcribe": "comprehend", "Textract": "rekognition",
    "FSx": "elasticfilesystem", "MSK": "kinesis", "AppStream": "ec2",
    "WorkSpaces": "ec2", "Chime": "sns", "Connect": "sns",
    "SecurityHub": "guardduty", "Macie": "guardduty", "DataSync": "s3",
    "Backup": "s3", "Transfer": "s3",
}


def load_aws_catalog(path):
    policies = []
    with open(path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            name = row.get("role", "").strip().strip('"')
            arn = row.get("arn", "").strip().strip('"')
            is_priv = row.get("metadata_is_privileged", "").strip().strip('"').lower() == "true"
            if name and arn:
                policies.append({
                    "name": name,
                    "arn": arn,
                    "is_privileged": is_priv,
                    "is_readonly": "readonly" in name.lower() or "readonly" in name.lower(),
                    "is_fullaccess": "fullaccess" in name.lower() or "full" in name.lower(),
                    "is_admin": "admin" in name.lower() or "administrator" in name.lower(),
                    "is_service_role": "service-role" in arn.lower() or "servicerole" in name.lower(),
                })
    return policies


def get_service_for_policy(policy_name):
    for keyword, service in POLICY_SERVICE_MAP.items():
        if keyword.lower() in policy_name.lower():
            return service
    return random.choice(list(SERVICE_ACTIONS.keys()))


def get_actions_for_policy(policy_name, is_readonly=True, is_fullaccess=False):
    service = get_service_for_policy(policy_name)
    
    if service not in SERVICE_ACTIONS:
        service = random.choice(list(SERVICE_ACTIONS.keys()))
    
    actions_map = SERVICE_ACTIONS[service]
    
    if is_fullaccess:
        return ["*"]
    elif is_readonly:
        return random.sample(actions_map["read"], min(random.randint(2, 4), len(actions_map["read"])))
    else:
        read_actions = random.sample(actions_map["read"], min(random.randint(1, 3), len(actions_map["read"])))
        write_actions = random.sample(actions_map["write"], min(random.randint(1, 2), len(actions_map["write"])))
        return read_actions + write_actions


def generate_rows_for_user(entity_name, entity_type, policies_with_actions):
    rows = []
    for policy_name, policy_arn, actions in policies_with_actions:
        for action in actions:
            rows.append({
                "EntityName": entity_name,
                "EntityArn": f"arn:aws:iam::123456789012:{entity_type.lower()}/{entity_name}",
                "EntityType": entity_type,
                "PolicyArn": policy_arn,
                "PolicyName": policy_name,
                "Effect": "Allow",
                "Action": action,
                "Resource": "*",
            })
    return rows


def generate_dataset(catalog, n_normal, n_anomalies_per_type, seed, dataset_name):
    random.seed(seed)
    
    all_rows = []
    labels = []
    
    readonly_policies = [p for p in catalog if p["is_readonly"] and not p["is_service_role"]]
    fullaccess_policies = [p for p in catalog if p["is_fullaccess"] and not p["is_service_role"]]
    admin_policies = [p for p in catalog if p["is_admin"] and not p["is_service_role"]]
    all_user_policies = [p for p in catalog if not p["is_service_role"]]
    mixed_policies = [p for p in catalog if not p["is_readonly"] and not p["is_fullaccess"] 
                      and not p["is_admin"] and not p["is_service_role"]]
    
    if len(readonly_policies) < 5:
        readonly_policies = all_user_policies[:50]
    if len(fullaccess_policies) < 3:
        fullaccess_policies = [p for p in catalog if "full" in p["name"].lower()][:10]
    if len(admin_policies) < 2:
        admin_policies = [{"name": "AdministratorAccess", "arn": "arn:aws:iam::aws:policy/AdministratorAccess"}]

    print(f"  Generating {n_normal} normal users...")
    for i in range(n_normal):
        name = f"User_Normal_{i:03d}"
        n_policies = random.choices([1, 2, 3, 4], weights=[15, 40, 30, 15])[0]
        selected = random.sample(readonly_policies, min(n_policies, len(readonly_policies)))
        
        policy_actions = []
        for p in selected:
            actions = get_actions_for_policy(p["name"], is_readonly=True)
            policy_actions.append((p["name"], p["arn"], actions))
        
        all_rows.extend(generate_rows_for_user(name, "User", policy_actions))
        labels.append((name, "Normal"))

    print(f"  Injecting {n_anomalies_per_type} SuperAdmin anomalies...")
    for i in range(n_anomalies_per_type):
        name = f"ANOMALY_SuperAdmin_{i:02d}"
        
        admin_p = admin_policies[0] if admin_policies else {"name": "AdministratorAccess", "arn": "arn:aws:iam::aws:policy/AdministratorAccess"}
        admin_actions = [
            "iam:CreateUser", "iam:AttachUserPolicy", "iam:CreateRole",
            "ec2:RunInstances", "ec2:TerminateInstances", "s3:DeleteBucket",
            "sts:AssumeRole", "lambda:CreateFunction", "iam:PassRole", "iam:*"
        ]
        
        extra = random.sample(readonly_policies, min(random.randint(3, 5), len(readonly_policies)))
        policy_actions = [(admin_p["name"], admin_p["arn"], admin_actions)]
        for p in extra:
            actions = get_actions_for_policy(p["name"], is_readonly=True)
            policy_actions.append((p["name"], p["arn"], actions))
        
        all_rows.extend(generate_rows_for_user(name, "User", policy_actions))
        labels.append((name, "SuperAdmin"))

    print(f"  Injecting {n_anomalies_per_type} WildcardAbuse anomalies...")
    for i in range(n_anomalies_per_type):
        name = f"ANOMALY_WildcardAbuse_{i:02d}"
        
        selected_full = random.sample(fullaccess_policies, min(random.randint(2, 3), len(fullaccess_policies)))
        if not selected_full:
            selected_full = [{"name": "AmazonEC2FullAccess", "arn": "arn:aws:iam::aws:policy/AmazonEC2FullAccess"}]
        
        policy_actions = []
        for p in selected_full:
            policy_actions.append((p["name"], p["arn"], ["*"]))
        
        all_rows.extend(generate_rows_for_user(name, "User", policy_actions))
        labels.append((name, "WildcardAbuse"))

    print(f"  Injecting {n_anomalies_per_type} PolicyHoarder anomalies...")
    for i in range(n_anomalies_per_type):
        name = f"ANOMALY_PolicyHoarder_{i:02d}"
        
        n_hoarded = random.randint(8, 12)
        selected = random.sample(readonly_policies, min(n_hoarded, len(readonly_policies)))
        
        policy_actions = []
        for p in selected:
            actions = get_actions_for_policy(p["name"], is_readonly=True)
            policy_actions.append((p["name"], p["arn"], actions))
        
        all_rows.extend(generate_rows_for_user(name, "User", policy_actions))
        labels.append((name, "PolicyHoarder"))

    print(f"  Injecting {n_anomalies_per_type} DormantAdmin anomalies...")
    for i in range(n_anomalies_per_type):
        name = f"ANOMALY_DormantAdmin_{i:02d}"
        
        admin_p = admin_policies[0] if admin_policies else {"name": "AdministratorAccess", "arn": "arn:aws:iam::aws:policy/AdministratorAccess"}
        policy_actions = [(admin_p["name"], admin_p["arn"], ["*"])]
        
        all_rows.extend(generate_rows_for_user(name, "User", policy_actions))
        labels.append((name, "DormantAdmin"))

    print(f"  Injecting {n_anomalies_per_type} BridgeUser anomalies...")
    for i in range(n_anomalies_per_type):
        name = f"ANOMALY_BridgeUser_{i:02d}"
        
        service_domains = random.sample(list(SERVICE_ACTIONS.keys()), min(5, len(SERVICE_ACTIONS)))
        policy_actions = []
        for svc in service_domains:
            matching = [p for p in readonly_policies if get_service_for_policy(p["name"]) == svc]
            if matching:
                p = random.choice(matching)
            else:
                p = random.choice(readonly_policies)
            actions = get_actions_for_policy(p["name"], is_readonly=True)
            policy_actions.append((p["name"], p["arn"], actions))
        
        all_rows.extend(generate_rows_for_user(name, "User", policy_actions))
        labels.append((name, "BridgeUser"))

    if n_anomalies_per_type >= 3:
        n_escalators = max(2, n_anomalies_per_type // 2)
        print(f"  Injecting {n_escalators} PrivilegeEscalator anomalies...")
        for i in range(n_escalators):
            name = f"ANOMALY_PrivEscalation_{i:02d}"
            
            iam_actions = ["iam:CreateUser", "iam:AttachUserPolicy", "iam:PutRolePolicy", 
                          "sts:AssumeRole", "iam:CreateAccessKey", "iam:PassRole"]
            iam_policy = {"name": "IAMFullAccess", "arn": "arn:aws:iam::aws:policy/IAMFullAccess"}
            extra = random.sample(readonly_policies, min(2, len(readonly_policies)))
            
            policy_actions = [(iam_policy["name"], iam_policy["arn"], iam_actions)]
            for p in extra:
                actions = get_actions_for_policy(p["name"], is_readonly=True)
                policy_actions.append((p["name"], p["arn"], actions))
            
            all_rows.extend(generate_rows_for_user(name, "User", policy_actions))
            labels.append((name, "PrivilegeEscalator"))

    if n_anomalies_per_type >= 3:
        n_exfil = max(2, n_anomalies_per_type // 2)
        print(f"  Injecting {n_exfil} DataExfiltrator anomalies...")
        for i in range(n_exfil):
            name = f"ANOMALY_DataExfil_{i:02d}"
            
            data_actions = [
                ("AmazonS3FullAccess", "arn:aws:iam::aws:policy/AmazonS3FullAccess",
                 ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation", "s3:ListAllMyBuckets", "s3:PutObject"]),
                ("AmazonRDSFullAccess", "arn:aws:iam::aws:policy/AmazonRDSFullAccess",
                 ["rds:DescribeDBInstances", "rds:DescribeDBClusters", "rds:DescribeDBSnapshots", "rds:CreateDBSnapshot"]),
                ("AmazonDynamoDBFullAccess", "arn:aws:iam::aws:policy/AmazonDynamoDBFullAccess",
                 ["dynamodb:Scan", "dynamodb:Query", "dynamodb:GetItem", "dynamodb:DescribeTable"]),
                ("AmazonRedshiftFullAccess", "arn:aws:iam::aws:policy/AmazonRedshiftFullAccess",
                 ["redshift:DescribeClusters", "redshift:GetClusterCredentials"]),
            ]
            
            selected = random.sample(data_actions, min(random.randint(3, 4), len(data_actions)))
            all_rows.extend(generate_rows_for_user(name, "User", selected))
            labels.append((name, "DataExfiltrator"))

    return all_rows, labels


def write_dataset(rows, labels, output_dir, name_prefix):
    os.makedirs(output_dir, exist_ok=True)
    
    dataset_path = os.path.join(output_dir, f"{name_prefix}_dataset.csv")
    labels_path = os.path.join(output_dir, f"{name_prefix}_labels.csv")
    
    fieldnames = ["EntityName", "EntityArn", "EntityType", "PolicyArn", "PolicyName", "Effect", "Action", "Resource"]
    with open(dataset_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    
    with open(labels_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["EntityName", "AnomalyType", "IsAnomaly"])
        for entity_name, atype in labels:
            is_anomaly = 0 if atype == "Normal" else 1
            writer.writerow([entity_name, atype, is_anomaly])
    
    return dataset_path, labels_path


def print_stats(labels, dataset_name):
    type_counts = defaultdict(int)
    for _, atype in labels:
        type_counts[atype] += 1
    
    total = len(labels)
    normal = type_counts.pop("Normal", 0)
    anomaly = total - normal
    
    print(f"\n  ┌──────────────────────────────────────────────┐")
    print(f"  │  {dataset_name:<44} │")
    print(f"  ├──────────────────────────────────────────────┤")
    print(f"  │  Total entities:     {total:<24}│")
    print(f"  │  Normal users:       {normal:<24}│")
    print(f"  │  Anomalous users:    {anomaly:<24}│")
    print(f"  │  Anomaly rate:       {anomaly/total*100:.1f}%{' '*(20-len(f'{anomaly/total*100:.1f}%'))}│")
    print(f"  ├──────────────────────────────────────────────┤")
    print(f"  │  Anomaly Breakdown:                          │")
    for atype, count in sorted(type_counts.items()):
        print(f"  │    {atype:<20} {count:>3} users{' '*(16-len(f'{count} users'))}│")
    print(f"  └──────────────────────────────────────────────┘")


def main():
    print("\n" + "=" * 60)
    print("  AntiGravity — Research Dataset Generator")
    print("=" * 60)
    
    if not os.path.exists(CATALOG_PATH):
        print(f"\nERROR: Cannot find AWS catalog at {CATALOG_PATH}")
        sys.exit(1)
    
    catalog = load_aws_catalog(CATALOG_PATH)
    print(f"\n  Loaded {len(catalog)} AWS managed policies from catalog")
    print(f"  - Read-only: {sum(1 for p in catalog if p['is_readonly'])}")
    print(f"  - Full access: {sum(1 for p in catalog if p['is_fullaccess'])}")
    print(f"  - Admin: {sum(1 for p in catalog if p['is_admin'])}")
    print(f"  - Service roles: {sum(1 for p in catalog if p['is_service_role'])}")
    
    print(f"\n{'─' * 60}")
    print("  Generating Dataset 1: Real AWS Catalog (200 users)")
    print(f"{'─' * 60}")
    
    rows1, labels1 = generate_dataset(
        catalog=catalog,
        n_normal=180,
        n_anomalies_per_type=4,
        seed=42,
        dataset_name="real_catalog"
    )
    d1_path, l1_path = write_dataset(rows1, labels1, OUTPUT_DIR, "real_catalog_200")
    print_stats(labels1, "Dataset 1: Real AWS Catalog")
    print(f"\n  Dataset: {d1_path}")
    print(f"  Labels:  {l1_path}")
    print(f"  Rows:    {len(rows1)}")
    
    print(f"\n{'─' * 60}")
    print("  Generating Dataset 2: Large Scale (1000 users)")
    print(f"{'─' * 60}")
    
    rows2, labels2 = generate_dataset(
        catalog=catalog,
        n_normal=900,
        n_anomalies_per_type=10,
        seed=2024,
        dataset_name="large_scale"
    )
    d2_path, l2_path = write_dataset(rows2, labels2, OUTPUT_DIR, "large_scale_1000")
    print_stats(labels2, "Dataset 2: Large Scale")
    print(f"\n  Dataset: {d2_path}")
    print(f"  Labels:  {l2_path}")
    print(f"  Rows:    {len(rows2)}")
    
    print(f"\n{'=' * 60}")
    print(f"  ✓ Both datasets generated in: {OUTPUT_DIR}")
    print(f"{'=' * 60}")
    print(f"\n  Run evaluation on each dataset:")
    print(f"    python evaluate.py --dataset Datasets/real_catalog_200_dataset.csv")
    print(f"    python evaluate.py --dataset Datasets/large_scale_1000_dataset.csv")
    print(f"    python evaluate.py --dataset Datasets/large_scale_1000_dataset.csv --seeds 5")
    print()


if __name__ == "__main__":
    main()
