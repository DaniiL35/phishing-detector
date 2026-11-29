# Phishing Detector

Scans an email for phishing signs, gives it a score from 0 to 100 and a verdict (Low risk, Suspicious, Likely phishing), and lists every indicator it found with the evidence. It has a CLI and a small web app. On AWS it runs on two EC2 instances behind an Application Load Balancer, with the scan history in RDS PostgreSQL, built with Terraform and monitored with CloudWatch.

```
Verdict: LIKELY PHISHING  (score 100/100)
From:    Meridian Bank Security <rneridianbank.com>
Subject: URGENT: Your account will be suspended in 24 hours

Indicators found (18):
  ...
  +30  Sender domain is a lookalike
       rneridianbank.com looks like meridianbank
  ...
```

## Detection script (CLI)

`detector.py` scans an `.eml` file, or a `.txt` file with an email pasted into it, and prints the verdict, the score and every indicator with its evidence. Run it from `app/` with [uv](https://docs.astral.sh/uv/) (`-h` lists the options):

```bash
uv sync                                          # once: install the dependencies
uv run detector.py samples/phish_01.eml          # scan an email, no setup needed
uv run detector.py samples/phish_01.eml --json   # the same report as JSON
export DATABASE_URL=sqlite:///history.db         # needed for --db and --history
uv run detector.py samples/phish_01.eml --db     # also check the sender's earlier scans, and save this one
uv run detector.py --history                     # the last 20 scans, from the CLI and the web app
```

A scan:

```
$ uv run detector.py samples/borderline_01.eml
Verdict: SUSPICIOUS  (score 35/100)
From:    Meridian Bank <meridianbank.com>
Subject: How was your visit to our branch?

Indicators found (2):
  +20  Replies go to a different domain than the sender
       From: meridianbank.com, Reply-To: meridianbank.zendesk.com
  +15  Link uses a known URL shortener
       https://bit.ly/3mRdnSv

History not checked (use --db)
```

With `--db`, the CLI uses the same database as the web app, so CLI and web scans count towards each other's History indicator. To see it, scan `phish_01.eml` with `--db` twice: the second report adds `Sender domain was flagged as phishing before`.

Samples in `app/samples/`:

| File | Score | Shows |
|---|---|---|
| `phish_01.eml` | 100 | Almost every indicator: lookalike sender, IP link, `.pdf.exe` attachment, urgent wording, SPF and DMARC fail |
| `no_reply_to.eml` | 70 | Lookalike sender with no Reply-To, so only the Return-Path is compared |
| `pasted_body.txt` | 95 | Pasted text with no headers: only the body checks run |
| `borderline_01.eml` | 35 | Suspicious: Reply-To on another domain and a `bit.ly` link |
| `legit_01.eml` | 0 | A real-looking bank email with a bounce subdomain |

## Indicators and scoring

| Category | Indicator | Points |
|---|---|---|
| Links | Text shows one host, link goes to another | 30 |
| | Raw IP address · destination hidden after `@` | 25 |
| | Lookalike characters (punycode) | 20 |
| | URL shortener · risky TLD | 15 |
| | HTTP instead of HTTPS · can't be parsed | 10 |
| Sender | Lookalike of a known brand (`rneridianbank.com`, `paypa1.com`, `paypal-verify.com`) | 30 |
| | Display name fakes a brand | 25 |
| | Reply-To on another domain · DMARC fail | 20 |
| | SPF fail · DKIM fail | 15 |
| | Return-Path on another domain · SPF softfail | 10 |
| | Not signed (no DKIM) | 5 |
| Wording | Asks for a password or card details | 25 |
| | Urgent · threatening · money or prize | 15 |
| | Generic greeting | 5 |
| Attachments | Program or script (`.exe`, `.js`, `.iso`, …) | 30 |
| | Program behind a document name (`.pdf.exe`) · Office macros | 20 |
| | Declared type doesn't match the name | 15 |
| History | Sender domain was flagged as phishing before | 20 |

- Domains are compared by registered domain, so `bounce.meridianbank.com` is the same company as `meridianbank.com`.
- Duplicates are merged: one finding per rule, with its points counted once.
- History is only added when the rest already scores 30 or more. Earlier scans back up other signs, but can't flag a clean email by themselves. Only earlier scans of the same sender domain with the verdict Likely phishing count, not Suspicious or Low risk ones.
- Score = min(total, 100). **0–29 Low risk, 30–59 Suspicious, 60+ Likely phishing.**

"History of actions" means a log of every scan in the database (shown in the page and with `--history`), plus the History indicator that uses it.

## Web app

The page (`static/index.html`) takes an uploaded `.eml` or `.txt`, or pasted text. It shows the verdict, a score bar, the points per category and every indicator. Below it is the scan history, where `Served by` shows the instance and AZ that answered, so you can see the ALB splitting the work.

Run it locally from `app/`:

```bash
export DATABASE_URL=sqlite:///history.db     # the scan history, the app won't start without a database
uv run uvicorn app:app --reload              # http://localhost:8000
```

| Route | What it does |
|---|---|
| `GET /` | The page |
| `GET /health` | `{"status": "ok"}` for the ALB health check. Doesn't touch the database |
| `POST /api/scan` | Form field `file` or `text`. Returns the report as JSON, with `served_by` and `history_saved`. 400 if empty, 413 if over the upload limit |
| `GET /api/history?limit=20` | The last scans, newest first. `limit` is clamped to 1–100 |

| Environment variable | Used for |
|---|---|
| `DATABASE_URL` | Locally: `sqlite:///history.db`. A Postgres URL (`postgresql+psycopg://...`) works too |
| `DB_SECRET_ARN`, `DB_HOST`, `DB_NAME`, `AWS_REGION` | On AWS, instead of `DATABASE_URL`: the password is read from Secrets Manager. Set by the EC2 user data |
| `SERVED_BY` | Shown as `Served by`. On AWS the instance ID and AZ, default `local` |
| `MAX_UPLOAD_MB` | The upload limit, default 5 |

## Design

- `parser.py` reads an `.eml` or pasted text into plain facts: sender, Reply-To, Return-Path, auth results, bodies, attachment names and types.
- `detector.py` turns the facts into findings, a score and a verdict. It's also the CLI.
- `history.py` saves and reads scans (SQLite locally, PostgreSQL on AWS).
- `app.py` is the API and serves `static/index.html`. It has no detection logic of its own.

The CLI and the web app call the same `analyze(email, history=...)`. The history lookup is passed in as a function (`count_flagged`), so the detection code never touches the database or AWS, and the tests run without either. Run the tests from `app/` with `uv run pytest`.

A file counts as an email if it has at least one of `From`, `To`, `Subject`, `Date`, `Received` or `Message-ID`. Otherwise all of it is treated as pasted body text, so a first line like `Note: …` isn't read as a header.

Lookalikes are caught by comparing the sender's domain name with the brand list (`meridianbank`, `paypal`, `microsoft`) after swapping lookalike letters (`rn`→`m`, `vv`→`w`, `0`→`o`, `1`→`l`). It's flagged if it's at least 85% similar to a brand or contains the brand's name, and isn't one of the brand's real domains.

Nothing crashes on bad input. The page shows email content with `textContent` only (no stored XSS), and email content is never logged. The history keeps the filename, sender domain, score and verdict, not the email itself.

## Architecture

![AWS architecture](docs/screenshots/architecture.png)

The ASG balances its 2 instances over the 3 AZs, so they normally run in two different AZs. The third AZ is where a replacement goes if an AZ fails or runs out of capacity. Each instance runs the app (FastAPI and the page) as a Docker container pulled from ECR.

Terraform is in two stacks. `infra/bootstrap/` holds the long-lived, almost free parts: the state bucket, ECR and the SNS topic (local state). `infra/` is the environment, with its state in that bucket.

## Deploy on AWS

From the repo root (needs the AWS CLI in `eu-north-1`, Terraform ≥ 1.16, Docker and `just`). Put your email in `infra/bootstrap/terraform.tfvars` first (copy the `.example`).

```bash
just bootstrap           # once: state bucket, ECR, SNS email (confirm it)
terraform -chdir=infra apply -target=aws_db_instance.main   # optional: start RDS early, it takes the longest
just push                # build the image, tagged with the last commit that changed app/
just apply               # the rest; ends when both instances are healthy, prints alb_url, dashboard_url and logs_url
just load                # optional: 2 minutes of scans through the ALB, to watch the dashboard react
just destroy             # delete the environment, the bootstrap stays
just check-destroyed     # prints nothing if the state is empty and no EC2 instance, NAT gateway, load balancer or RDS is left
just destroy-bootstrap   # optional: also delete the state bucket, ECR and the SNS topic (runs destroy first)
```

A new version is commit → `just push` → `just apply`: the newest image is deployed and an instance refresh starts 2 new instances and removes the old 2 once the new ones are healthy, so capacity never drops. That's the only time 4 run (the ASG's max); otherwise it's always 2.

## AWS decisions

Where AWS has a managed feature, it's used instead of building one: ALB health checks and the ASG replace failed instances, RDS makes the DB password and keeps it in Secrets Manager, Session Manager replaces SSH and a bastion, and CloudWatch with SNS does the monitoring and alerts.

| Aspect | What's built | Production next step |
|---|---|---|
| **Availability** | ALB over 3 AZs, 2 instances in different AZs, stateless app, `/health` doesn't touch the DB | One NAT per AZ, Multi-AZ RDS |
| **Reliability** | ASG with ELB health checks replaces failed instances; scans still work if the DB is down (`history_saved: false`); rolling deploys that launch the new instances first; state in S3 (versioned, locked) | Longer backups; applies from CI |
| **Permissions** | Instance role: SSM, CloudWatch agent, ECR read, and reading only the one DB secret. Terraform user (made by hand in the account, not in Terraform): CLI only, IAM limited to `phishing-detector-*` roles | Permissions boundary, short-lived credentials, a separate DB user |
| **Security** | Instances and RDS in private subnets with no public IPs; each security group only accepts the layer in front; no SSH (Session Manager); IMDSv2; encrypted disks and DB; DB password made by RDS and kept in Secrets Manager; TLS to RDS; non-root container; 5 MB upload limit; no secrets in Git (`*.tfvars`, Terraform state and `.env` are git-ignored, only `terraform.tfvars.example` is committed) | HTTPS with a domain + ACM, WAF |

A missing DB setting stops the app at startup, so a broken deploy never gets healthy and the old instances keep serving. A DB outage only degrades: scans keep working and the page says they weren't saved, the history returns 500, and the `db-errors` alarm fires within 5 minutes.

## Monitoring

All in CloudWatch, built by Terraform in `infra/monitoring.tf`. The dashboard (`dashboard_url`) starts with every alarm's state, then answers each question:

| Question | Dashboard | Alarm (emails when it fires and when it's OK again) |
|---|---|---|
| Are the instances healthy? | Healthy / unhealthy targets, EC2 status checks | `unhealthy`: fewer than 2 healthy for 2 min |
| CPU and system resources? | CPU % per instance; memory and disk % (CloudWatch agent) | `cpu-high`: an instance over 80% for 5 min. `memory-high`: over 85% for 5 min |
| Requests to the load balancer? | Requests per minute, total and per instance | |
| Succeeding or failing? | 2XX / 4XX / 5XX share, 5XX % in the time range | `5xx-rate`: over 5% of requests in 2 of 3 min. `db-errors`: the app couldn't reach the database |
| Is it fast? | Response time p50 / p95 / p99, and per endpoint | `latency-p95`: over 1 s in 3 of 5 min |
| App logs? | Errors and warnings, latest logs, scans by verdict and per instance | |

Why the alarms look like this:

- **The worst instance, not the average.** CPU and memory alarm on the busiest instance, so one stuck instance isn't hidden by an idle one.
- **A rate, not a count.** 5 errors is a lot at 10 requests a minute and nothing at 1,000. It counts the load balancer's own 502/503/504 too (no healthy instance, app crashed mid-request), not only the app's 5XX.
- **p95, not the average.** An average of 25 ms can hide 1 in 20 users waiting seconds.
- **The DB outage the ALB can't see.** A scan still returns 200 when RDS is down (`history_saved: false`), so a log metric filter counts the app's `could not save the scan` / `could not read the history` lines.
- **Alarms are 1–2 minutes late** (ALB metrics arrive late), so the Auto Scaling group also emails each launch and termination as it happens, with the reason (e.g. failed ELB health check). In the failure drill they arrived 1–2 minutes before the alarm (see [screenshots](#screenshots)).

**Logs:** CloudWatch Logs `/phishing-detector/app` (`logs_url`), one stream per instance, kept 7 days. One line per request (`request method=POST path=/api/scan status=200 ms=12.3`; unknown paths are logged as `other` and `/health` is left out) and per scan (`scan verdict=... score=...`, never the email itself). The dashboard reads them with Logs Insights.

If the site is down: dashboard → target group health reason → Session Manager → `sudo docker logs app` and `/var/log/cloud-init-output.log`.

## Performance

- **Scaling.** The assignment asks for two instances, so the group stays at 2. The app is stateless, so scaling out would be one target tracking policy on CPU. The `cpu-high` alarm and the CPU-per-instance widget show when it's needed. EC2 metrics are every minute (detailed monitoring), so the alarm reacts quickly.
- **Finding the slow part.** Response time p95 and p99 (the average hides the slow requests); time per endpoint from the request log lines (ALB metrics aren't split by path); CPU and requests per instance.
- **Per instance.** 2 uvicorn workers, uploads capped at 5 MB. A `t3.micro` has a 10% CPU baseline and spends CPU credits above it. It runs in unlimited mode (the default), so it isn't throttled, but long busy periods cost extra.
- **Database.** If it can't be reached, a scan still answers, just slower: at most two database calls, each gives up after 3 s.
- **Load test.** `just load` sends 2 minutes of scans and counts the status codes. In the rehearsal, about 1,000 scans in a minute through the ALB had an average response time of 25 ms.
- **Next steps:** an index on `scans (sender_domain, verdict)` for the History lookup, and ElastiCache to cache reports of repeated emails.

## Cost

Small instances: 2 × `t3.micro` and a `db.t4g.micro` RDS (20 GB gp3, 1-day backups). About $3 a day with everything up (the NAT gateway and ALB are most of it). There's an AWS Budgets alert (set up in the account, not in Terraform), and everything is destroyed when idle. RDS skips its final snapshot, so `just destroy` leaves only the bootstrap: the state bucket and the ECR images cost a few cents a month, and `just destroy-bootstrap` removes them too.

## Assumptions and limitations

- Input is an `.eml` or pasted text. Pasted text without headers only gets the body checks.
- Region `eu-north-1` (set by the account). HTTP only: there's no domain for a certificate.
- The brand list is a small sample, and the wording rules are English only.
- It's rule-based, so there will be false positives and negatives.
- SPF/DKIM/DMARC pass ≠ safe: an attacker can set all three up on a lookalike domain.
- Some legitimate domains use non-English letters, such as Hebrew domains ending in `.ישראל`. They get the punycode finding too, which is why it's 20 points and not an automatic verdict.
- Attachments are judged by name and declared type, not by their bytes. Archives aren't opened.
- There's one NAT gateway and single-AZ RDS (see the table above).

## Rehearsal results

A full run on 29 Nov 2026, the way the demo goes:

| Step | Result |
|---|---|
| Pre-create RDS (`-target`, 9 resources) | 7 min 51 s |
| `just apply` (the other 34 resources) | 5 min 04 s, both targets healthy in 2 AZs |
| 1 minute of scans through the ALB | 1004 requests, all 200, split 51/49 between the instances |
| New page deployed (`just push` + `just apply`) | 27 s, then a rolling refresh of 8 min 28 s with no failed health checks |
| Failure drill: `docker stop app` on one instance | Target unhealthy after 36 s, replaced by the ASG after 1 min 21 s, 2 healthy again after 3 min 39 s. 3 of 64 scans failed, all in the first 30 s |
| `just destroy` (43 resources) | 3 min 23 s, `just check-destroyed` empty |

What the run showed:

- **The alarm is late.** It fired at 3 min 37 s, when the replacement was already healthy, because ALB metrics reach CloudWatch with a 1–2 minute lag. The ASG fixes the problem; the alarm tells you it happened. *Since then:* the ASG also emails each replacement as it happens.
- **Failures before the health check notices.** Until 2 checks fail (up to 30 s), the ALB still sends some requests to the dead instance. *Since then:* checks every 10 s instead of 15 s, so up to 20 s.
- **Deploys trigger the alarm too.** The refresh kept 50% healthy, so one instance served alone for a few minutes. *Since then:* deploys launch the new instances first (`min_healthy_percentage = 100`, `max_healthy_percentage = 200`).

A second run the same day, after those changes:

| Step | Result |
|---|---|
| `just load` (2 minutes, 20 in parallel) | 8,105 scans, all 200, about 4,000 a minute. p95 about 70 ms, busiest instance about 30% CPU, no alarm |
| Failure drill: `docker stop app` on one instance | Target unhealthy after about 22 s (was 36 s), replacement launched after 1 min, 2 healthy again after 3 min. The ASG's emails came at 1 and 2 min, with the cause: *"an instance was taken out of service in response to an ELB system health check failure"*. The `unhealthy` alarm fired at about 4 min and was OK at about 6 min |
| Deploy (instance refresh) | 5 min 36 s (was 8 min 28 s). The 2 new instances started first (4 running), were healthy after about 2 min, then the old 2 were removed. Never fewer than 2 healthy, no alarm |

## Screenshots

Click an image to see it full size.

<table>
  <tr>
    <td rowspan="3" align="center" valign="top">
      <a href="docs/screenshots/01-scan-phishing.png"><img src="docs/screenshots/01-scan-phishing.png" alt="Scan result and history" width="320"></a><br>
      <sub>Scan of <code>phish_01.eml</code>: 100/100. The history shows scans served from <code>eu-north-1a</code> and <code>1b</code></sub>
    </td>
    <td align="center" valign="top">
      <a href="docs/screenshots/02-target-group.png"><img src="docs/screenshots/02-target-group.png" alt="Target group with 2 healthy targets" width="520"></a><br>
      <sub>Target group: 2 healthy targets, in <code>eu-north-1a</code> and <code>1b</code></sub>
    </td>
  </tr>
  <tr>
    <td align="center" valign="top">
      <a href="docs/screenshots/03-dashboard.png"><img src="docs/screenshots/03-dashboard.png" alt="CloudWatch dashboard" width="520"></a><br>
      <sub>The dashboard after <code>just load</code> (8.1K scans, 0% 5XX, p95 67 ms) and the failure drill (the dip in healthy instances)</sub>
    </td>
  </tr>
  <tr>
    <td align="center" valign="top">
      <a href="docs/screenshots/04-alarm.png"><img src="docs/screenshots/04-alarm.png" alt="Unhealthy alarm history" width="520"></a><br>
      <sub>The unhealthy alarm in the failure drill: 1 healthy instance for 3 minutes, then ALARM (red) and back to OK. The red at the start is <code>just apply</code>, before the instances were healthy</sub>
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center" valign="top">
      <a href="docs/screenshots/05-alert-emails.png"><img src="docs/screenshots/05-alert-emails.png" alt="Alert emails from the failure drill" width="860"></a><br>
      <sub>Alert emails from the failure drill, newest first: the Auto Scaling termination email (18:21) arrives before the alarm (18:23), which goes back to OK</sub>
    </td>
  </tr>
</table>
