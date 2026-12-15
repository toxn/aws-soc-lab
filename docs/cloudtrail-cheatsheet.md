# CloudTrail event cheatsheet

The events below are worth knowing by name. They appear in the analyzer's
triage output because each one changes who can get in, what can be seen, or
what is exposed. None of them is proof of an attack on its own.

## Access and identity

| Event | What it means | Why an attacker cares | ATT&CK |
|---|---|---|---|
| `ConsoleLogin` | Someone signed in to the console | Initial access with a stolen password | T1078.004 |
| `CreateUser` | A new IAM user exists | A clean identity that outlives the stolen one | T1136.001 |
| `CreateAccessKey` | A long-lived API key was issued | Persistent programmatic access | T1098.001 |
| `CreateLoginProfile` | Console password enabled for a user | Turns an API-only identity into a login | T1098.001 |
| `AttachUserPolicy` / `AttachRolePolicy` | A managed policy was attached | Fast path to administrator | T1098.003 |
| `PutUserPolicy` / `PutRolePolicy` | An inline policy was written | Narrow, quiet privilege grant | T1098.003 |
| `AddUserToGroup` | Group membership changed | Inherit someone else's permissions | T1098.003 |
| `CreatePolicyVersion` | A policy version was replaced | Rewrite permissions without a new policy name | T1098.003 |
| `UpdateAssumeRolePolicy` | A role's trust policy changed | Let an outside account assume your role | T1098.003 |
| `DeactivateMFADevice` | MFA removed from a user | Removes the last speed bump | T1556.006 |

## Defense evasion and logging

| Event | What it means | Why an attacker cares | ATT&CK |
|---|---|---|---|
| `StopLogging` | A trail was stopped | Blind the account before the loud part | T1562.008 |
| `DeleteTrail` | A trail was deleted | Remove the evidence pipeline | T1562.008 |
| `UpdateTrail` | Trail settings changed | Redirect or weaken log delivery | T1562.008 |
| `PutEventSelectors` | Which events get logged changed | Drop the event types that would catch them | T1562.008 |
| `DeleteFlowLogs` | VPC flow logs removed | Hide network movement | T1562.008 |

## Discovery

| Event | What it means | Why an attacker cares | ATT&CK |
|---|---|---|---|
| `ListUsers` | IAM users enumerated | Find targets and naming patterns | T1087.004 |
| `ListRoles` | IAM roles enumerated | Find assumable identities | T1087.004 |
| `ListAccessKeys` | Keys listed | Find credentials to steal or disable | T1087.004 |
| `DescribeInstances` | EC2 inventory read | Map what is running and where | T1580 |
| `GenerateCredentialReport` | All-account credential report | One call, every identity's state | T1087.004 |
| `GetCallerIdentity` | "Who am I?" | Cheap validation of a stolen key | T1078.004 |

## Data and secrets

| Event | What it means | Why an attacker cares | ATT&CK |
|---|---|---|---|
| `PutBucketAcl` | Bucket ACL changed | Make stored data world-readable | T1530 |
| `PutBucketPolicy` | Bucket policy changed | Open or backdoor a bucket | T1530 |
| `PutObjectAcl` | Single object ACL changed | Expose one file quietly | T1530 |
| `DeletePublicAccessBlock` | Account/bucket guardrail removed | Prerequisite for public access | T1530 |
| `GetSecretValue` | Secrets Manager secret read | Harvest database and API credentials | T1552 |
| `GetParameter` | SSM parameter read | Harvest configuration and secrets | T1552 |

## Noise that is usually fine

- Calls with `sourceIPAddress` set to `AWS Internal` or an AWS service
  principal (`cloudtrail.amazonaws.com`, `ec2.amazonaws.com`) are AWS acting
  on your behalf, not a person.
- `ConsoleLogin` records for root often have an empty `Username`. Trust
  `userIdentity.type == "Root"`, not the display field.
- Your own setup actions look exactly like attacker actions. The difference is
  that you can name the action and the time you did it.
- Read-only calls are still reconnaissance. `Describe*`, `List*`, and `Get*`
  can map an account without changing a single thing.

## Three questions for every signal

1. **Who?** Is this a human, a service, or a key you forgot about?
2. **From where?** Is the IP expected for that person and that time of day?
3. **With what result?** Did the call succeed? A denied call still tells you
   someone tried.
