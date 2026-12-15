# AWS Cloud SOC Log Analysis Lab

Turn on CloudTrail in your own AWS account, generate a few real events, pull
the logs out with a browser, and read them with a Python script that has no
dependencies. No SIEM, no agents, no servers, no subscription JUST FREEEEEEEEEEEEEEEEEEEEEEEEE

This is a piece of my SOC lab that survives the lab being torn down: the habit
of asking "what happened here, and how would I know?" The tools are free. The
skill is not for sale.

```
 you (browser)
      |
      v
 CloudTrail ---------> Event history ---------> logs/events.json
      |                                             |
      +-------------> S3 trail (*.json.gz) ----------+
                                                    v
                                      scripts/analyze_logs.py
                                                    |
                                                    v
                                      one-page investigation
```

## If you only have ten minutes

You do not need an AWS account to try the analysis:

```bash
git clone https://github.com/toxn/aws-soc-lab.git
cd aws-soc-lab
python3 scripts/analyze_logs.py logs/sample-events.json
```

The sample is a sanitized attack timeline. Read
[the walkthrough](#step-5-read-it-like-an-analyst) below to see what it is telling
you, then come back and capture your own logs.

## What you get

| Piece | What it does |
|---|---|
| `scripts/analyze_logs.py` | Summarizes CloudTrail events: logins, errors, root use, IAM changes, log tampering, S3 exposure, source IPs |
| `logs/sample-events.json` | 18 synthetic events telling one small incident, safe to commit and share |
| `docs/cloudtrail-cheatsheet.md` | The event names worth knowing, why they matter, and their ATT&CK technique |
| `templates/investigation-report.md` | A one-page report you can actually finish |
| This README | The setup, in the order a human would do it |

## What you need

- A personal AWS account (a lab account, **not** a work account)
- A browser
- Linux, macOS, or WSL with Python 3.8+
- 30–45 minutes, most of it waiting for AWS

No AWS CLI is required. It is optional in step 3.

## Cost, honestly

| Thing | Cost |
|---|---|
| CloudTrail, one trail, management events | $0 |
| S3 storage for a lab's worth of logs | a few cents at most, usually $0.00 |
| Downloading the logs | $0 |
| Python script | $0 |
| AWS Budgets alarm | $0 (first two budgets) |

Total: **under $0.05/month**, and probably $0.00.

You still need a payment method to open an AWS account. A $1 budget alarm is a
guardrail, not a charge. The ways people accidentally spend money here:

- Turning on **GuardDuty or Security Hub** and leaving the trial running.
- Turning on **CloudTrail data events** for a busy bucket.
- Sending trail logs to **CloudWatch Logs** or encrypting with a customer
  managed **KMS** key.

All three are deliberately off in this lab. Check the current AWS pricing page
before you change that, because free tiers move.

## Safety rules

1. Use an account you own. Do not run this against an employer's account.
2. Do not put real credentials, customer data, or production logs in this repo.
   `logs/*` is gitignored for that reason.
3. Do not make a bucket public to "see what happens". The sample already
   contains that scenario.
4. If you stop the trail to generate an event, start it again immediately.
   A gap in logging is the one mistake that matters.

---

## Step 0: Make the account safe

Do this before CloudTrail. It takes ten minutes and prevents the two classic
lab disasters: a surprise bill and a compromised root account.

1. **Turn on MFA for root.** Sign in as root, open the account menu, go to
   **Security credentials**, and assign an authenticator app. Root is for
   billing and break-glass only.
2. **Create a $1 budget alarm.** Billing and Cost Management → Budgets →
   Create budget → Zero spend or a fixed $1 monthly budget, with your email.
3. **Create an admin IAM user.** IAM → Users → Create user → `soc-admin`, give
   it console access, attach `AdministratorAccess`, and add MFA. Sign out of
   root and use `soc-admin` from now on. (AdministratorAccess is fine in a
   throwaway lab; it is not fine anywhere else.)
4. **Pick one home region** and stay there. CloudTrail will still cover all
   regions if you enable the multi-region trail below.

You will see a small temporary authorization charge when you add the payment
method. That is normal and is refunded or dropped.

## Step 1: Turn on CloudTrail

Search for **CloudTrail** in the console → **Trails** → **Create trail**.

| Setting | Use | Why |
|---|---|---|
| Trail name | `aws-soc-lab-trail` | Boring names are easier to find later |
| Storage | Create a new S3 bucket, e.g. `aws-soc-lab-<your-initials>-2026` | Bucket names are globally unique |
| Log file encryption | SSE-S3 | SSE-KMS with a customer key adds a monthly cost |
| CloudWatch Logs | Off | This lab reads files, not a live stream |
| Management events | Read and write | Logins, IAM, S3 control-plane changes |
| Data events | Off | Object-level S3/Lambda events are high volume and cost money |
| Insights events | Off | Not needed for a first lab |
| Multi-region trail | On | One trail that sees every region |

Create the trail. The first log file can take up to 15 minutes to appear in S3,
though **Event history** in the console usually shows events within about five
minutes.

**What is a management event?** Anything that controls the account: signing in,
creating a user, changing a bucket policy, stopping a trail. Reading an object
*inside* a bucket is a data event and is not captured here. That is the right
trade for this lab.

Leave the trail running. It is the telemetry, it is free, and history you did
not collect cannot be recovered.

## Step 2: Make some noise

You can finish the lab without simulating an attack, because
`logs/sample-events.json` already contains one. But your own events are more
convincing, and they teach you what normal looks like.

Sign in as `soc-admin` and do these in the console:

| Action | Events you should generate |
|---|---|
| Sign in normally | `ConsoleLogin` (success, MFA) |
| IAM → Users → create `soc-lab-test` with console access, no permissions | `CreateUser`, `CreateLoginProfile` |
| Open `soc-lab-test` → Security credentials → create an access key | `CreateAccessKey` |
| In a private window, sign in as `soc-lab-test` and try to open IAM → Users | `ConsoleLogin`, `AccessDenied` on `ListUsers` |
| Sign out and try one wrong password for `soc-lab-test` | `ConsoleLogin` (failure) |
| Create a test S3 bucket, then delete it | `CreateBucket`, `DeleteBucket` |

One wrong password is enough. Do not hammer the login page; you are generating
a log line, not running a brute-force test.

Optional, and only if you are comfortable with it: stop the trail, wait a
minute, and start it again. You will get `StopLogging` and `StartLogging`
events. **Start it again before you do anything else.** The sample dataset
already shows what this looks like, so skipping it costs you nothing.

Wait five minutes before moving on.

## Step 3: Get the logs out

### Option A: The browser (recommended)

CloudTrail → **Event history**. Pick a time range that covers your actions.
Use **Download events** → **JSON**. Save the file as `logs/events.json`.

Open it in a text editor first. A valid export starts with `[` or `{"Records"`.
If you saved an HTML page instead, you downloaded the console, not the events.

Event history keeps 90 days. If the range is huge, narrow it with a filter
before downloading.

### Option B: The S3 trail files

In the S3 bucket created by CloudTrail, follow:

```
AWSLogs/<account-id>/CloudTrail/<region>/<year>/<month>/<day>/
```

Download the `*.json.gz` files into `logs/events/`. The script reads gzip
directly, so there is no need to unzip anything.

If you have the AWS CLI configured:

```bash
aws s3 cp \
  "s3://YOUR-BUCKET/AWSLogs/YOUR-ACCOUNT-ID/CloudTrail/us-east-1/2026/12/10/" \
  logs/events/ --recursive --exclude "*" --include "*.json.gz"
```

Change the bucket, account, region, and date. Files arrive in batches, so the
day folder may only contain part of the day.

### Option C: The CLI, one JSON file

```bash
aws cloudtrail lookup-events --max-results 50 > logs/events.json
```

The script understands this shape too.

## Step 4: Run the analyzer

```bash
python3 scripts/analyze_logs.py logs/sample-events.json
```

No pip install, no virtualenv, no requirements file.

Abridged output:

```
==============================================================
 AWS CLOUD SOC - CLOUDTRAIL TRIAGE
==============================================================
Events analyzed : 18
Time range      : 2026-12-10 13:58:02 -> 2026-12-10 14:17:20 UTC
Accounts        : 111122223333
Regions         : us-east-1

--- CONSOLE LOGINS ---
  2026-12-10 13:58:02  Success  MFA: Yes      secops                   203.0.113.24
! 2026-12-10 14:02:15  Failure  MFA: No       root                     198.51.100.77
! 2026-12-10 14:03:30  Success  MFA: No       root                     198.51.100.77
  2026-12-10 14:15:33  Success  MFA: Yes      secops                   203.0.113.24

--- TRIAGE SIGNALS ---

Defense evasion (1)
  2026-12-10 14:11:40  StopLogging    root   198.51.100.77   CloudTrail logging was stopped

Account manipulation (3)
  2026-12-10 14:08:14  CreateUser       root   198.51.100.77   New IAM user created
  2026-12-10 14:08:59  CreateAccessKey  root   198.51.100.77   New access key created
  2026-12-10 14:09:31  AttachUserPolicy root   198.51.100.77   Policy attached to a user

--- BOTTOM LINE ---
* 6 watched event(s) that change access, logging, or data exposure
* 2 failed console login(s)
* 9 root event(s)
```

Then point it at your own export:

```bash
python3 scripts/analyze_logs.py logs/events.json
# or a folder of S3 files
python3 scripts/analyze_logs.py logs/events/
```

The `[+] ... event(s)` lines go to stderr so the report stays pipeable:

```bash
python3 scripts/analyze_logs.py logs/events.json > reports/2026-12-10.txt
```

### What the sections mean

| Section | How to read it |
|---|---|
| Event breakdown | What happened, not who did it. A count of 40 `DescribeInstances` is a fact, not a finding |
| Failed / denied calls | Attempts. A failed call still tells you someone tried |
| Console logins | Success, failure, MFA, identity, source IP. The `!` marks a failure or a login without MFA |
| Root account activity | Root is break-glass. Any root event outside billing deserves an explanation |
| Triage signals | Events that change access, logging, or data exposure, grouped by what they change |
| Source addresses | The shape of the activity. One IP doing everything is a lead; AWS service IPs are normal |
| Bottom line | Counts, not a verdict. Do not let a script call an incident for you |

## Step 5: Read it like an analyst

Here is the story in `logs/sample-events.json`. All times UTC, all IPs from
documentation ranges so nothing points at a real network.

| Time | Event | Reading |
|---|---|---|
| 13:58 | `secops` signs in with MFA from 203.0.113.24 | Normal start of day |
| 14:02 | Two root login failures from 198.51.100.77, no MFA | Someone is guessing root credentials |
| 14:03 | Root login **succeeds**, still no MFA | The root password is now compromised |
| 14:04 | `DescribeInstances` as root | Reconnaissance from the same address |
| 14:05–14:06 | `lab-analyst` denied `DescribeInstances` and `ListUsers` | A second, low-privilege key is being tested |
| 14:08 | `CreateUser` → `svc-backup` | Persistence: a new identity |
| 14:09 | `CreateAccessKey` then `AttachUserPolicy` → AdministratorAccess | The new identity gets long-lived admin access |
| 14:10 | `PutBucketAcl` → `public-read` on the log bucket | Data exposure, and the logs are the target |
| 14:11 | `StopLogging` on `org-trail` | The lights go out |
| 14:14 | `DescribeInstances` and `GetCallerIdentity` as `svc-backup` | The new key is in use |
| 14:15 | `secops` signs back in with MFA | A human returns |
| 14:16–14:17 | `GetTrailStatus`, `StartLogging` | Logging is restored |

The last few rows are the most useful. A defender noticed and restored
logging six minutes after it stopped. That six minutes is the detection gap,
and it is the number you would put in a report.

### The questions the tool cannot answer

- **Is 198.51.100.77 malicious?** The script does not know. Check the ASN, the
  VPN, and whether that person travels. In this sample it is a documentation
  range, which is a hint that the data is synthetic.
- **Was the root login authorized?** Only the account owner knows. Ask.
- **Is `svc-backup` a real service account?** Look for a ticket, a Terraform
  change, or a human who remembers creating it.
- **Why was the bucket made public?** Maybe a broken deployment. Maybe theft.
- **Did the `StopLogging` call come from your own setup?** This is why you
  write down what you did. Your own actions are indistinguishable from an
  attacker's in the log.

### A five-minute triage routine

1. **Start with logins.** Who authenticated, from where, with MFA, and did it
   succeed? Failures followed by a success are the pattern that matters.
2. **Look for identity changes.** New users, new keys, new policies. Ask
   whether each one maps to a change you can name.
3. **Look for logging changes.** `StopLogging`, `DeleteTrail`, `UpdateTrail`,
   `PutEventSelectors`. There is almost never a benign reason during an
   incident.
4. **Look for exposure.** Bucket ACLs, bucket policies, public access blocks.
5. **Write the timeline before you write the theory.** The order of events is
   evidence. The story you build around it is a hypothesis.

## Step 6: Write the report

Copy the template somewhere gitignored:

```bash
mkdir -p reports
cp templates/investigation-report.md reports/2026-12-10-root-login.md
```

For the sample, a defensible summary is:

> At 14:03 UTC the root account signed in without MFA from 198.51.100.77 after
> two failed attempts. Over the next eight minutes that session created
> `svc-backup`, issued it an access key, attached `AdministratorAccess`, set
> the log bucket ACL to `public-read`, and stopped `org-trail`. The new key was
> used from the same address at 14:14. Logging was restored at 14:17 by
> `secops`. Treat the root password and any keys used from 198.51.100.77 as
> compromised.

That paragraph is worth more than a dashboard screenshot. It has a time, an
identity, an action, a scope, and a recommendation. Someone who was not there
can act on it.

## Step 7: Keep it running, or clean up

**Keep it:** leave the trail on. It costs nothing and builds history. Add a
lifecycle rule to the log bucket to expire objects after 90 days if you want to
keep storage near zero. Keep the budget alarm.

**Clean up the test identity:**

- IAM → Users → delete `soc-lab-test` and any access keys you created.
- Delete the test S3 bucket if you made one.

**Full teardown:**

- CloudTrail → Trails → delete `aws-soc-lab-trail`.
- S3 → empty and delete the trail bucket. Deleting the trail does not delete
  the bucket.
- IAM → delete `soc-admin` *after* you are sure you can get back in as root.
- Billing → remove the budget if you are leaving AWS entirely.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `No events found` | Wrong path, an HTML file saved from the console, or an S3 object listing instead of event JSON |
| Event history is empty | CloudTrail not enabled in that region, or you are outside the 90-day window |
| The trail bucket has no files | Wait 15 minutes; check the region/year/month/day path |
| Every source IP looks like AWS | Those are service calls (`AWS Internal`), not people |
| The analyzer only shows my login | That may be all that happened; check the time range and wait for delivery |
| `Could not read ... BadGzipFile` | A partial download; download the file again |
| Login events show `Unknown` MFA | Older or partial records; check `additionalEventData.MFAUsed` |
| `KeyError` or a traceback | Open an issue with the command, Python version, and a redacted event sample |

## Going further

- **Add one real-time alert.** EventBridge rule for `StopLogging` → SNS topic →
  email. This is the smallest possible detection pipeline and it fits in the
  free tier.
- **Query with Athena.** Point Athena at the trail bucket and ask questions
  across months instead of files. Cost is per query, usually pennies.
- **Try GuardDuty for 30 days,** then turn it off. Compare its findings with
  what you found by hand. Do not leave the trial running.
- **Port the signals to Sigma.** The event names in the analyzer map cleanly
  to rules; `docs/cloudtrail-cheatsheet.md` gives you the ATT&CK tags.
- **Run a second capture a week later** and diff the two reports. Baselines are
  the part everyone skips.

## What this lab is not

- Not a SIEM. There is no ingestion daemon, no dashboard, and no retention
  policy beyond S3.
- Not real-time. You are reading files after the fact.
- Not a complete detection set. It watches a small, opinionated list of
  events, and a real adversary will find gaps.
- Not production guidance. AdministratorAccess and a personal root login are
  lab choices, not recommendations for a company.

Saying that out loud is part of the lab. A detection you cannot explain is
worse than one you never wrote.

## Repository layout

```
aws-soc-lab/
├── scripts/analyze_logs.py          # the analyzer
├── logs/
│   ├── sample-events.json           # synthetic incident, safe to share
│   └── README.md                    # where real exports go (gitignored)
├── docs/cloudtrail-cheatsheet.md    # event reference + ATT&CK mapping
├── templates/investigation-report.md
├── .gitignore
└── LICENSE
```

## License

MIT. Fork it, teach with it, change the sample story.
