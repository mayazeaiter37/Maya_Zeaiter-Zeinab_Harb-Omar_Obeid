# Sprint II Report — Omar Obeid (Services 7–9)

Services owned: **Service 7 Vulnerability Management**, **Service 8 Notification and Alert Management**, **Service 9 Security Playbook and Response Automation**.
Professional enhancements: **Incomplete Workflow Alerts**, **Third-Party Notification Provider**, **Security Response Recommendation**.

> Draft for the team's Word report. Each `[SCREENSHOT]` marks a screenshot to take from my own running system, with the command and a ready-made caption. Numbers below come from runs on my machine (macOS 26, Apple Silicon, Python 3.14.7 in the venv, Python 3.11 in the containers, Docker 28.1.1).

---

## 3. Sprint II Overview (Omar Obeid)

Sprint II turns my three Sprint I services into units that can each be built, tested, deployed and measured on their own. It also adds three security features.

* **Engineering work:** each service has its own folder (`services/vulnerabilities`, `services/notifications`, `services/playbooks`) with a PyBuilder `build.py`, a `Makefile`, a pytest suite, a `Dockerfile` and a profiling script. The three containers share the team's SQLite volume and `secnet` network.
* **Enhancement 1, Incomplete Workflow Alerts (Service 9 → Service 8):** finds response actions still Pending past a time limit, notifies the responsible user once, and never sends the same alert twice.
* **Enhancement 2, Third-Party Notification Provider (Services 7 and 8):** Critical vulnerabilities are also emailed to the asset owner through an external provider. The provider is a mock HTTP provider running as its own container. Each delivery has a recorded status; failures are retried and recorded, and the API key is a Docker secret.
* **Enhancement 3, Security Response Recommendation (Service 9):** suggests a playbook and a remediation priority (P1–P4 with a deadline) from severity, CVSS score and asset context. It explains every rule it applied.
* **Optimizations:** profiling showed an N+1 query pattern in all three services. Each was replaced by a single JOIN query.

---

## 4. PyBuilder and Makefile (Omar Obeid)

**PyBuilder (`services/<svc>/build.py`)** sets:

* **Metadata:** name `secir-<svc>-service`, version 2.0.0, author Omar Obeid, summary, licence and repository URL.
* **Dependencies:** runtime dependencies from the pinned `requirements.txt`; build dependency `pytest`.
* **Plugins:** `python.core`, `python.install_dependencies`, `python.distutils` and `pypi:pybuilder_pytest`.

**Custom task `stage_sources`:** it copies the service module, `service_app.py`, `schema.sql` and the shared modules the service imports into `src/main/python`. Each service is packaged alone without duplicating code in git.

* Vulnerabilities also stages `notification_provider.py` and `notifications_service.py`, because Critical alerts are sent from there.
* Playbooks also stages `workflow_alerts.py`, `recommendations.py` and `incidents_service.py` (incident categories).
* Notifications also stages the mock provider, because its tests exercise it.

**Default task chain:** `stage_sources → install_dependencies → run_unit_tests → publish`. The tests run inside PyBuilder's own virtualenv, and the result is an sdist and a wheel in `target/dist/`.

| Makefile target | Purpose |
|---|---|
| `help` | List the targets |
| `install` | Create `.venv` if missing; install runtime and dev requirements |
| `build` | PyBuilder build (`pyb`) |
| `test` | `pytest -v tests` |
| `coverage` | pytest-cov line and branch coverage (terminal report and `htmlcov/`) |
| `profile` | cProfile, line_profiler and memory_profiler on the repeatable workload |
| `run` | Run the service alone (5107 / 5108 / 5109) |
| `package` | Build and copy the wheel and sdist into `dist/` |
| `docker-build`, `docker-up`, `docker-logs`, `docker-restart`, `docker-down` | Image and container lifecycle through Compose |
| `clean` | Remove `target/`, `src/`, `dist/`, caches and coverage files |
| `provider-run` (notifications only) | Run the mock provider locally on port 5110 |

**Results on my machine (`make build`):**

| Service | Tests inside the build | Build time | Artefacts |
|---|---|---|---|
| Vulnerabilities | 83 passed | 25.6 s | `secir_vulnerabilities_service-2.0.0-py3-none-any.whl`, `.tar.gz` |
| Notifications | 40 passed, 1 skipped | 22.0 s | `secir_notifications_service-2.0.0-py3-none-any.whl`, `.tar.gz` |
| Playbooks | 76 passed | 26.6 s | `secir_playbooks_service-2.0.0-py3-none-any.whl`, `.tar.gz` |

**Screenshots to take** (for each service; run from its folder):

* `[SCREENSHOT]` `make help`
  Caption: *Omar Obeid – Vulnerability Management – Req 1 Build – Makefile targets*
* `[SCREENSHOT]` `make build`, showing the end of the output with `BUILD SUCCESSFUL`, the task list and the passed tests
  Caption: *Omar Obeid – Vulnerability Management – Req 1 Build – PyBuilder build successful*
* `[SCREENSHOT]` `make package && ls -l dist`
  Caption: *Omar Obeid – Vulnerability Management – Req 1 Build – wheel and sdist produced*
* `[SCREENSHOT]` `ls target/dist/*/` and `cat target/dist/*/setup.py | head -30`, showing the contents of the generated files
  Caption: *Omar Obeid – Vulnerability Management – Req 1 Build – contents of the generated setup.py*
* `[SCREENSHOT]` `make clean && ls`
  Caption: *Omar Obeid – Vulnerability Management – Req 1 Build – clean target removes build output*

Repeat the list for Notification and Alert Management and for Security Playbook and Response Automation.

---

## 5. Pytest (Omar Obeid)

**Strategy:**

* Each service has a test file in `services/<svc>/tests/`.
* The shared `testing_support.py` builds a seeded template database in a temporary folder, and the `db_path` fixture gives every test a fresh copy. Tests never touch `security_system.db`.
* Requests go through the Flask test client of the service's own app.
* Tokens are minted per role (admin, analyst, regular user, auditor).
* The external provider is replaced by a fake transport with `monkeypatch`, so tests are fast and need no network.
* Every test checks both the HTTP code and the effect on the database (rows, audit logs, notifications).

| Service | File | Result | Coverage (line + branch) |
|---|---|---|---|
| Vulnerabilities | `test_vulnerabilities_service.py` | **83 passed, 0 failed, 0 skipped** | 87% total; `vulnerabilities_service.py` 94% |
| Notifications | `test_notifications_service.py` | **40 passed, 0 failed, 1 skipped** | 92% total; `notifications_service.py` 99%, `notification_provider.py` 81% |
| Playbooks | `test_playbooks_service.py` | **76 passed, 0 failed, 0 skipped** | 90% total; `playbooks_service.py` 93%, `recommendations.py` 98%, `workflow_alerts.py` 73% |

**The skipped test is intentional.** `test_live_provider_round_trip` is an integration test against the real mock-provider container. It runs only when `NOTIFY_PROVIDER_IT_URL` is set:

```bash
NOTIFY_PROVIDER_IT_URL=http://127.0.0.1:5110/v1/messages NOTIFY_PROVIDER_IT_KEY=$(cat ../../secrets/notify_provider_api_key.txt) make test
```

**Representative tests:**

* **Vulnerabilities, CVE format:** parametrized valid formats (`CVE-1999-0001`, 7-digit ids, lower case) and invalid ones (`CVE-24-1234`, 3-digit id, underscores, year 1998 or 2999, letters). The invalid ones are checked with `pytest.raises(ApiError)` on `raise_if_errors` → 400.
* **Vulnerabilities, CVSS 0–10:** the boundaries 0, 0.1, 9.9 and 10 are accepted. −0.1, 10.1, 11, 7.55 (two decimals), `"7.5"` and `True` are rejected. `severity_for_score` is checked at every band edge (3.9/4.0, 6.9/7.0, 8.9/9.0).
* **Vulnerabilities, status transitions:** the full flow Open → Under Investigation → In Progress → Resolved (resolution date set automatically) → Closed. Skipping a step, going backwards, or changing a Closed record → 400. A resolution date is accepted only when the status is Resolved or Closed.
* **Vulnerabilities, other cases:** role matrix (401 without a token, 403 for analyst, auditor and regular user on create), 404 for a missing asset or vulnerability, 409 for the same CVE on the same asset, read-only fields.
* **Notifications, own data only:** a regular user sees exactly their own 2 notifications. Opening another inbox is 403, and the attempt is written to the audit log as `UNAUTHORIZED_ACCESS`. Admin and auditor may see any inbox. An analyst's search is limited to their own inbox.
* **Notifications, marking as read:** sets `status = Read` and `read_date`. A second call is idempotent and keeps the first date. Someone else's notification → 403; the unread count drops by one.
* **Playbooks, unique step numbers:** a duplicate step → 409 with the existing steps listed; the same number in another playbook is allowed; 0, −1, `"2"`, 1.5 and `True` → 400.
* **Playbooks, Pending → In Progress → Completed:** a full flow with progress %. Pending → Completed is rejected (400); a Completed action is frozen. A later step cannot start before the earlier steps are done (409). Analysts can only update their own actions (403). An unassigned step is taken by whoever starts it.
* **Enhancements:** covered in sections 9–11, for example no duplicate alerts, the atomic claim, retries, permanent errors, the key never shown, priority arithmetic and category inference.
* **500/503:** fault injection shows that the body has an `error_id` and no internal detail, and that 503 sends `Retry-After: 30`.

**Screenshots to take:**

* `[SCREENSHOT]` `cd services/vulnerabilities && make test`, showing the end of the output with **83 passed**
  Caption: *Omar Obeid – Vulnerability Management – Req 2 Pytest – 83 passed, 0 failed, 0 skipped*
* `[SCREENSHOT]` `cd services/notifications && make test`, showing **40 passed, 1 skipped** and the skip reason (`pytest -rs`)
  Caption: *Omar Obeid – Notification and Alert Management – Req 2 Pytest – 40 passed, 1 skipped (integration test)*
* `[SCREENSHOT]` `cd services/playbooks && make test`, showing **76 passed**
  Caption: *Omar Obeid – Security Playbook and Response Automation – Req 2 Pytest – 76 passed*
* `[SCREENSHOT]` `make coverage` for each service (terminal table)
  Caption: *Omar Obeid – <service> – Req 4 Coverage – pytest-cov line and branch coverage*

---

## 6. Docker (Omar Obeid)

* **Images:** `python:3.11-slim`, built from the project root with pinned requirements and only the modules each service needs.
  * Each image runs as the non-root user `appuser` (uid 10001) under gunicorn (1 worker, 4 threads).
  * A `HEALTHCHECK` calls `/`, and `APP_ENV=production` is set.
* **Ports:** `5107→5000` (vulnerabilities), `5108→5000` (notifications), `5109→5000` (playbooks). The mock provider is `notify-provider` on `5110→5000`; the host port exists only to inspect its outbox and switch its mode.
* **No secrets in images:** `SECRET_KEY` and `NOTIFY_PROVIDER_API_KEY` are Docker secrets mounted at `/run/secrets/...` at run time (`*_FILE` variables).
* **Network `secnet`:** the vulnerabilities and notifications services reach the provider by name (`http://notify-provider:5000/v1/messages`). A token issued by `users-service` (5101) is accepted on 5107–5109 because all services share the signing-key secret.
* **Volume `secir-data` at `/data`:** holds the SQLite file shared by every service. Data survives removing and recreating a container.
* **Playbooks settings:** the playbooks container runs the workflow-alert scanner every `WORKFLOW_ALERT_SCAN_INTERVAL_SECONDS` (300) with a threshold of `WORKFLOW_ALERT_THRESHOLD_MINUTES` (1440).

**Results on my machine:**

* **Build:** `docker compose up -d --build` built 4 images of about 224 MB each: `secir/vulnerabilities-service:2.0.0`, `secir/notifications-service:2.0.0`, `secir/playbooks-service:2.0.0` and `secir/notify-provider:1.0.0`. The `db-init` job seeded the volume and exited with 0.
* **Status (`docker compose ps`):**

```
NAME                    STATUS                    PORTS
secir-notifications     Up 22 seconds (healthy)   0.0.0.0:5108->5000/tcp
secir-notify-provider   Up 23 seconds (healthy)   0.0.0.0:5110->5000/tcp
secir-playbooks         Up 22 seconds (healthy)   0.0.0.0:5109->5000/tcp
secir-users             Up 22 seconds (healthy)   0.0.0.0:5101->5000/tcp
secir-vulnerabilities   Up 22 seconds (healthy)   0.0.0.0:5107->5000/tcp
```

* **Logs:** the playbooks log shows `Workflow alert scanner started: every 300s, threshold 1440 min`, and gunicorn answers the health check (`GET / 200`).
* **Networking:** from inside `secir-vulnerabilities`, `http://notify-provider:5000/health` answered `{"status":"ok"}`. A Critical vulnerability created on 5107, with a token issued by `users-service` on 5101, was delivered to the provider container over `secnet`: `external_alert: {status: Sent, attempts: 1, provider_message_id: msg-1001}`. The provider log shows `POST /v1/messages 202` from 172.18.0.4.
* **Secrets:** `docker inspect` shows only `APP_ENV`, `PROJECT_ROOT`, `SECURITY_DB_PATH` and Python variables in the image, with no key. `/run/secrets/` inside the container holds `secret_key` and `notify_provider_api_key`, owned by `appuser`.
* **Stop/restart:** `make docker-restart` (playbooks) showed `Exited (0)`, then `Up (health: starting)`, then healthy.
* **Persistence:** vulnerability 7 was still returned by `GET /vulnerabilities/search?cve=CVE-2024-3400` after `docker compose rm -sf vulnerabilities-service && docker compose up -d vulnerabilities-service`.
* **Integration test:** with the containers running, `NOTIFY_PROVIDER_IT_URL=http://127.0.0.1:5110/v1/messages make test` in `services/notifications` gives **41 passed, 0 skipped**.

**Screenshots to take:**

* `[SCREENSHOT]` `docker compose up -d --build vulnerabilities-service notifications-service playbooks-service notify-provider`
  Caption: *Omar Obeid – Services 7–9 – Req 3 Docker – images built and containers started*
* `[SCREENSHOT]` `docker images | grep secir`
  Caption: *… – built images*
* `[SCREENSHOT]` `docker compose ps`, showing `(healthy)` and `0.0.0.0:5107->5000/tcp` etc.
  Caption: *Omar Obeid – Vulnerability Management – Req 3 Docker – docker ps on port 5107* (one caption covers 5107–5110)
* `[SCREENSHOT]` `docker compose logs --tail 20 vulnerabilities-service` (and the other two)
  Caption: *… – container logs*
* `[SCREENSHOT]` `cd services/playbooks && make docker-restart`, showing `Exited` and then `Up`
  Caption: *Omar Obeid – Security Playbook and Response Automation – Req 3 Docker – stop and restart*
* `[SCREENSHOT]` `docker compose exec vulnerabilities-service python -c "import urllib.request;print(urllib.request.urlopen('http://notify-provider:5000/health').read())"`
  Caption: *… – the vulnerabilities container reaches the provider over secnet*
* `[SCREENSHOT]` Persistence: create a vulnerability, `docker compose rm -sf vulnerabilities-service && docker compose up -d vulnerabilities-service`, then GET it again
  Caption: *… – data persists in the secir-data volume*
* `[SCREENSHOT]` `docker inspect secir/vulnerabilities-service:2.0.0 --format '{{json .Config.Env}}'`, showing no key in the image
  Caption: *… – no secret in the image environment*
* `[SCREENSHOT]` the generated configuration files (Dockerfile, the compose block), shown as files, not as proof of execution
  Caption: *… – Dockerfile and docker-compose configuration*

---

## 7. Profiling and optimization (Omar Obeid)

**Method:**

* `services/<svc>/profiling/profile_service.py` uses Maya's `profiling_support.py`: a throw-away database with a fixed data set (2,000 users, 1,000 assets, 5,000 incidents), plus my own deterministic data for each service.
* The real service routes are called through the Flask test client with an admin token.
* The tools are wall-clock timing (median of 5 runs after a warm-up), cProfile, line_profiler (on the route functions and repository methods) and memory_profiler (peak RSS and per-line increments), plus `tracemalloc` for peak Python allocations.
* Coverage comes from `make coverage` (section 5).
* The same script and workload produced `results/before/` (Sprint I code) and `results/after/`. `results/comparison.txt` is the table below.

### Optimization 1: Vulnerabilities — list and search (5,000 vulnerabilities; 5 × `GET /vulnerabilities` + 40 × `GET /vulnerabilities/search?severity=..&status=..`)

* **Before:**
  * cProfile: `_present` had 35,000 calls and 6.45 s of 6.75 s cumulative time.
  * line_profiler: the line `asset = assets.get_by_id(vulnerability.affected_asset_id)` was hit 35,000 times, took 6,533 ms, and was **89.5%** of `_present`.
  * The filtering was already done in SQL. The cost was one extra `SELECT … FROM assets` per listed vulnerability (N+1).
* **Change:** `VulnerabilityRepository.search_with_assets()` does the filters and the asset summary in **one SQL statement** (`vulnerabilities LEFT JOIN assets`, every filter a bound parameter). Entities use `shallow_dict` instead of the recursive `dataclasses.asdict`. Single-record routes still look the asset up, which is one query.

| Metric | Before | After | Change |
|---|---|---|---|
| Median wall time (ms) | 6460.22 | 283.74 | **−95.6%** |
| cProfile function calls | 2,522,700 | 1,052,800 | −58.3% |
| cProfile total time (ms) | 6752.16 | 417.31 | −93.8% |
| Peak Python allocations (MiB) | 11.58 | 11.77 | +1.6% |

### Optimization 2: Notifications — search (10,000 notifications; 40 × `GET /notifications/search?type=..&severity=..` with 500 hits each + 100 × `GET /notifications/user/<id>`)

* **Before:** line_profiler showed `user = users.get_by_id(notification.user_id)` was hit 20,000 times, took 3,719 ms, and was **90.9%** of `_present`. Every search result ran its own user query.
* **Change:** `NotificationRepository.filter()` joins `users` and returns `(notification, username)` pairs from **one query**.

| Metric | Before | After | Change |
|---|---|---|---|
| Median wall time (ms) | 3689.07 | 258.26 | **−93.0%** |
| cProfile function calls | 1,519,390 | 706,970 | −53.5% |
| cProfile total time (ms) | 4048.40 | 376.32 | −90.7% |
| Peak Python allocations (MiB) | 0.99 | 0.99 | 0.0% |

### Optimization 3: Playbooks — `GET /playbooks/{id}` and `GET /playbooks` (300 playbooks × 6 actions; 5 × list + 300 × get by id)

* **Before:**
  * `GET /playbooks/{id}` ran two queries (the playbook, then its actions).
  * `GET /playbooks` ran 1 + N queries: `for_playbook` had 1,500 calls, taking 314 ms and **97.7%** of `get_all`.
* **Change:** `PlaybookRepository._with_actions()` fetches the playbook(s) and their actions with **one LEFT JOIN** ordered by step number, and groups the rows in Python.

| Metric | Before | After | Change |
|---|---|---|---|
| Median wall time (ms) | 555.14 | 204.59 | **−63.1%** |
| cProfile function calls | 1,227,377 | 648,692 | −47.1% |
| cProfile total time (ms) | 794.51 | 347.27 | −56.3% |
| line_profiler `get_playbook` total (ms) | 199.6 | 95.4 | −52% |
| Peak Python allocations (MiB) | 0.79 | 1.23 | +55.7% |

**Analysis and limitations:**

* All three gains come from fewer SQLite round trips, not from faster Python. The remaining time is mostly token verification, which costs one user lookup per request, and JSON serialization.
* **Playbooks memory:** peak Python allocations went up (+0.44 MiB) because the JOIN repeats the playbook columns on every action row. That is an accepted trade-off for 600 → 300 queries on the 300 get-by-id calls and 301 → 1 queries per list call.
* **Peak RSS is not used as evidence:** it varies by tens of MiB between identical runs. Two runs of the same "after" code gave 99.6 MiB and 137.6 MiB, because the allocator does not return memory to the OS. The comparison files still list it, but I do not claim an RSS change.
* **Environment:** measured on a laptop with SQLite in the same process. Absolute numbers would differ on another machine or with a networked database, where N+1 queries cost even more.

**Screenshots to take** (for each service):

* `[SCREENSHOT]` `make profile` output (summary JSON and the comparison table)
  Caption: *Omar Obeid – Vulnerability Management – Req 4 Profiling – before/after comparison*
* `[SCREENSHOT]` `head -40 profiling/results/before/cprofile.txt`, showing `_present` / `get_by_id` at the top
  Caption: *… – cProfile before optimization*
* `[SCREENSHOT]` `profiling/results/before/line_profile.txt` around the `assets.get_by_id` line (89.5%), and the same file in `after/`
  Caption: *… – line_profiler before and after*
* `[SCREENSHOT]` `profiling/results/after/memory_profile.txt`
  Caption: *… – memory_profiler line-by-line memory*
* `[SCREENSHOT]` `make coverage`
  Caption: *… – coverage report*

---

## 8. HTTP status codes (Omar Obeid)

* **Error body:** my services use the team's shared handlers, so every error has the same shape: `{"status": "error", "message", "developer": "Omar Obeid", "errors"?}`. `set_developer()` on each blueprint puts my name on success and error responses alike.
* **Unexpected errors:** the client gets only "Internal server error. The error has been logged" and a random `error_id`. The traceback goes only to the server log under that id. The fault-injection demo raises an exception that contains a fake file path, and the response does not include it.
* **503:** returned in two situations.
  * The database cannot be opened (shared handler, `Retry-After: 30`).
  * In my enhancement, `POST /notifications/deliveries/{id}/retry` returns 503 when the external provider is down, because that endpoint exists only to call it. This is a genuine dependency outage, not fault injection.

| Code | Vulnerability Management | Notification and Alert Management | Security Playbooks |
|---|---|---|---|
| 400 | invalid CVE `CVE-21-77`; CVSS 10.5; malformed JSON; Open → Resolved | unknown search parameter; severity `Urgent` | step number 0; action Pending → Completed |
| 401 | no token; forged token | no token | no token |
| 403 | analyst creates; regular user lists | user opens another inbox; user marks another's notification | auditor creates playbook; analyst updates someone else's action |
| 404 | `/vulnerabilities/9999` | `/notifications/9999`; recipient user 999 | `/playbooks/9999` |
| 409 | same CVE on the same asset | retry of an already-sent delivery | duplicate step number; later step before earlier steps |
| 500 | `X-Fault-Inject: 500` (local dev server) | same | same |
| 503 | `X-Fault-Inject: 503` (database unavailable) | provider down on retry; `X-Fault-Inject: 503` | `X-Fault-Inject: 503` |

**Difference between the codes:**

* **400:** the request is wrong.
* **401:** we don't know who you are.
* **403:** we know who you are, but your role or ownership doesn't allow this.
* **404:** the record doesn't exist.
* **409:** the request conflicts with the current state.
* **500:** our bug, hidden behind an id.
* **503:** a dependency is down; retry later.

**Demo setup:**

* All requests are in `postman/Omar_Obeid_Sprint2.postman_collection.json` (75 requests, 7 folders). Each request has a test that asserts its expected status.
* Folders 1–3 cover the status codes.
* The 500/503 requests go to local dev servers on 5157–5159, because production refuses fault injection:

```bash
cd services/vulnerabilities && APP_ENV=development ENABLE_FAULT_INJECTION=true SERVICE_PORT=5157 ../../.venv/bin/python service_app.py
# notifications 5158, playbooks 5159
```

**Verification:** before the screenshots, I replayed all 75 requests of the collection with a script that reads the collection file itself. The script, `postman/replay_Omar_Obeid.py`, takes each request's expected code from its test script. All three services and the provider ran locally on the ports above, with the 500/503 requests sent to the fault-injection servers. **75 of 75 returned the expected status code.** The response bodies matched as well; for example, the 500 body contained only the generic message and an `error_id`, with no path or traceback.

**Screenshots to take:** one Postman screenshot per code per service, showing the request, the response body and the status.
Caption: *Omar Obeid – Vulnerability Management – Req 5 Status codes – 400 invalid CVE format*

---

## 9. Professional Enhancement 1: Incomplete Workflow Alerts (Owner: Omar Obeid, Service 9; notifications through Service 8)

**Design:**

* **When an action became Pending:** a SQLite trigger fills `response_action_tracking(action_id, pending_since)` whenever a response action is inserted. The Sprint I table and its INSERT code are unchanged, and older rows are backfilled once.
* **Finding overdue actions:** a scan selects actions with `status = 'Pending' AND pending_since <= now − threshold`, in one query with the playbook, the responsible user and any existing alert.
* **Who is responsible:** the assigned responder. If the step is unassigned, the playbook's creator. An inactive or suspended responsible user is reported as skipped, not notified.
* **No duplicates:** `workflow_alerts` has `UNIQUE(action_id)`. The alert row is claimed with `INSERT OR IGNORE` before the notification is created. Two scans running at the same time cannot both win the claim, so an action is alerted at most once. Pending actions never come back after they move on, because the status only moves forward.
* **Triggers:**
  * `POST /playbooks/alerts/scan {threshold_minutes?}` (admin; 0–43,200, default `WORKFLOW_ALERT_THRESHOLD_MINUTES` = 1440);
  * a background thread in the playbooks container (`WORKFLOW_ALERT_SCAN_INTERVAL_SECONDS` = 300);
  * `python workflow_alerts.py` for cron.
* **Viewing alerts:** `GET /playbooks/alerts` (admin, auditor) lists the alerts that were sent.
* **Audit:** every alert is logged as `WORKFLOW_ALERT_SENT`. The notification has type System Notification, with High severity for High/Critical playbooks and Medium otherwise.

**Demonstration (Postman folder 4):**

* A new step 5 is assigned to analyst_karim.
* A scan with the 24 h threshold finds nothing overdue.
* A scan with threshold 0 sends alerts: Karim for step 5, and admin_maya as creator for the unassigned steps.
* A second scan reports `already_alerted` and sends nothing.
* Karim sees "Response action overdue" in his inbox, and the auditor lists the alerts.
* A negative threshold → 400; an analyst running a scan → 403.

**Tests:** assigned user notified; creator notified for an unassigned step; no duplicates over repeated scans (exactly one notification); atomic claim (`_claim` returns True then False); under-threshold and started actions ignored; suspended user skipped; threshold from configuration; validation; roles; background scanner off by default.

**Limitations:** the background thread runs in each gunicorn worker. That is fine with 1 worker, and the UNIQUE claim prevents duplicates even with more workers. There is a single alert per action, with no repeated reminder or escalation.

**Screenshots to take:**

* `[SCREENSHOT]` the threshold-0 scan, showing `alerted` with `notified_because`
  Caption: *Omar Obeid – Security Playbook and Response Automation – Enhancement 1 Workflow Alerts – overdue actions detected and users notified*
* `[SCREENSHOT]` the second scan with `already_alerted`
  Caption: *… – no duplicate alert on the second scan*
* `[SCREENSHOT]` Karim's inbox, showing the overdue notification
  Caption: *… – responsible user receives the alert*
* `[SCREENSHOT]` the 400 and 403 requests
  Caption: *… – validation and role enforcement*
* `[SCREENSHOT]` `docker compose logs playbooks-service | grep "Workflow alert scanner started"`
  Caption: *… – background scanner running in the container*

---

## 10. Professional Enhancement 2: Third-Party Notification Provider (Owner: Omar Obeid, Services 7 and 8)

**Design:**

* **When an email is sent:** when a vulnerability is created as Critical, or updated to Critical, Service 7 still creates the in-app notification. `notification_provider.py` then also emails the asset owner through the provider's HTTP API, with `POST {channel, from, to, subject, body, reference}` and `Authorization: Bearer <key>`.
* **Delivery status:** each email is a row in `notification_deliveries` with `status` (Pending → Sent / Failed / Skipped), `attempts`, `provider_message_id`, `last_error` and timestamps.
* **Failure handling:**
  * timeouts (`NOTIFY_PROVIDER_TIMEOUT_SECONDS` = 3), connection errors and 5xx answers are retried up to `NOTIFY_PROVIDER_MAX_ATTEMPTS` = 3, with exponential backoff (0.5 s, 1 s);
  * 400/401/403/404/422 answers are permanent and not retried;
  * a provider failure never fails the vulnerability request: the record is still created (201) and the response shows `external_alert.status = Failed`;
  * `POST /notifications/deliveries/{id}/retry` retries later: 503 while the provider is still down, 200 when sent, 409 if it was already sent (never sent twice).
* **Credentials:**
  * the API key is never in code, images or git: it is the Docker secret `notify_provider_api_key` (`NOTIFY_PROVIDER_API_KEY_FILE`);
  * `GET /notifications/provider` shows only its SHA-256 fingerprint;
  * audit logs mask the recipient (`m***@company.com`);
  * replacement procedure: `python scripts/rotate_provider_key.py`, then `docker compose up -d --force-recreate notify-provider vulnerabilities-service notifications-service`. After that the old key is rejected by the provider with 401.
* **Mock provider (`services/notifications/mock_provider`):** its own container on `secnet`. It checks the key in constant time and has an outbox (`GET /v1/messages`). It has modes `ok` / `down` (503) / `slow` (5 s, longer than the 3 s timeout) / `flaky` (the first attempt fails, the retry succeeds), switched with `POST /v1/mode`.

**Demonstration (Postman folder 5):**

* The provider configuration shows the key fingerprint.
* A wrong key is rejected with 401.
* A Critical vulnerability is Sent, and the message appears in the mock outbox.
* With the mode set to `down`, a Critical vulnerability is still 201, but the delivery is Failed after 3 attempts. A retry while still down gives 503; with the mode back to `ok`, the retry gives 200 Sent (7 attempts in total: 3 + 3 + 1); retrying again gives 409.
* With the mode set to `slow`, the delivery fails with "did not answer within 3s (timeout)" after 3 attempts.
* The deliveries list shows the status counts (on my run: Sent 2, Failed 1); a regular user gets 403.

**Tests:** first-attempt success; two transient failures then success (3 attempts); give-up after the maximum; a 401 is not retried; a missing key fails without calling the provider; HTTP error classification; timeout is retryable; the key never appears in the API output; the retry flow 503 → 200 → 409; delivery list and filter; the mock provider's key check and modes; the live round trip (skipped unless the container is running).

**Limitations:** delivery is synchronous within the request, so the worst case adds about 3 × timeout seconds. A message queue would decouple it. The mock keeps its outbox in memory. Email only: the `sms` channel exists in the schema but has no provider.

**Screenshots to take:** each step of folder 5 (status code and body), plus `docker compose logs notify-provider` and `GET /v1/messages`.
Caption: *Omar Obeid – Vulnerability Management / Notification and Alert Management – Enhancement 2 Third-Party Provider – <operation>*

---

## 11. Professional Enhancement 3: Security Response Recommendation (Owner: Omar Obeid, Service 9)

**Endpoint:** `POST /playbooks/recommendations` (admin, analyst). The body is one of:

* `{"vulnerability_id": n}`: severity, CVSS score and asset come from the vulnerability. The incident category is inferred from keywords in its title and description, for example "remote code execution" → Malware Infection.
* `{"incident_id": n}`: category, severity and asset come from the incident.
* `{"severity", "cvss_score", "asset_id", "incident_category"}` (manual input): severity is derived from CVSS if omitted, and must match it if both are given.

**Priority rules (0–10, rounded half-up):**

* base = CVSS score, or 2 / 5 / 7.5 / 9.5 for Low / Medium / High / Critical when there is no CVSS score;
* × asset criticality weight: 0.8 / 1.0 / 1.15 / 1.3;
* \+ asset status: Active 0, Under Maintenance −0.5, Inactive −1.5;
* \+0.5 if the asset has another open High/Critical vulnerability; +0.5 if it has an open incident;
* level: ≥ 9 **P1** (fix within 24 h), ≥ 7 **P2** (72 h), ≥ 4 **P3** (14 days), otherwise **P4** (30 days). The answer includes `remediate_by`.

**Playbook match:** +50 for the same category; +30 for the same severity, minus 10 per level apart; +5 if the playbook has steps. Playbooks under 30 points are not suggested. The answer has the best match, up to 2 alternatives with their reasons, and a note recommending a new playbook when no category matches.

**Transparency:** every answer contains a `rationale` list, for example "base 10.0 = CVSS score", "x 1.15 for asset criticality High", and the `rules_version`. Every call is audited as `RESPONSE_RECOMMENDED`.

**Demonstration (Postman folder 6):**

* Log4Shell (CVSS 10, HR Portal with High criticality) → P1 10.0, Ransomware Containment.
* RC4 on an inactive Low asset → a low priority.
* The phishing incident → Phishing Response (50 + 30 + 5 = 85).
* Manual input → the computed score.
* An uncovered category → a note.
* Validation errors: 400, 404 and 403.

**Tests:** score arithmetic for each criticality/status combination (for example 7.5 × 1.3 − 1.5 = 8.3, which found and fixed a float-rounding bug), the exposure bonus and the clamp to 10, category inference, ranking, validation (9 cases) and roles.

**Limitations:** rule-based, not learned. The keyword inference can misclassify unusual descriptions. Threat-indicator context (Service 4) is not yet used.

**Screenshots to take:** each request in folder 6, showing `priority.rationale` and `recommended_playbook`.
Caption: *Omar Obeid – Security Playbook and Response Automation – Enhancement 3 Recommendation – <case>*

---

## 12. Limitations and lessons learned (Omar Obeid)

* **N+1 queries:** they were invisible in Sprint I with 6 records, but cost 90%+ of request time at realistic sizes. Profiling with a large deterministic data set found them immediately.
* **SQLite:** a single SQLite file on a shared volume is fine for a course project. Concurrent writers from several containers are serialized, so production would use a server database.
* **Synchronous delivery:** provider delivery happens inside the request. A message broker (RabbitMQ) would make it asynchronous and retry in the background.
* **Workflow alerts:** they run on a schedule, so an alert can arrive up to one scan interval late.
* **Testing:** a fake transport made provider failures (timeouts, 401, 503) easy and fast to test. One integration test against the real container covers the wiring.

---

## 13. References

* Flask 3.1, Werkzeug, itsdangerous — https://flask.palletsprojects.com
* PyBuilder 0.13 and pybuilder_pytest — https://pybuilder.io
* pytest 9, pytest-cov, coverage.py — https://docs.pytest.org, https://coverage.readthedocs.io
* cProfile/pstats (Python standard library), line_profiler 5.1, memory_profiler 0.61, tracemalloc
* Docker 28 and Docker Compose (secrets, networks, volumes, healthchecks) — https://docs.docker.com
* gunicorn 27 — https://gunicorn.org
* SQLite (triggers, `INSERT OR IGNORE`, `EXPLAIN QUERY PLAN`, JOIN) — https://sqlite.org/docs.html
* FIRST CVSS v3.1 qualitative severity rating scale — https://www.first.org/cvss/v3.1/specification-document
* MITRE CVE identifier format — https://www.cve.org/ResourcesSupport/AllResources/CNARules
* Postman — https://learning.postman.com

## Evidence index (Omar Obeid)

The screenshots are in `evidence/omar_sprint2_screenshots/`. Insert each one in the Word report beside its section, with this caption:

| File | Caption |
|---|---|
| `01_vulnerabilities_make_help.png` | *Omar Obeid – Vulnerability Management – Req 1 Build – make help - Makefile targets* |
| `02_vulnerabilities_make_build.png` | *Omar Obeid – Vulnerability Management – Req 1 Build – make build - PyBuilder build successful* |
| `03_vulnerabilities_make_package.png` | *Omar Obeid – Vulnerability Management – Req 1 Build – make package - wheel and sdist produced* |
| `04_vulnerabilities_generated_setup_py.png` | *Omar Obeid – Vulnerability Management – Req 1 Build – contents of the generated setup.py* |
| `05_vulnerabilities_make_clean.png` | *Omar Obeid – Vulnerability Management – Req 1 Build – make clean removes build output* |
| `06_vulnerabilities_make_test.png` | *Omar Obeid – Vulnerability Management – Req 2 Pytest – make test - passed/failed/skipped counts* |
| `07_vulnerabilities_make_coverage.png` | *Omar Obeid – Vulnerability Management – Req 4 Coverage – make coverage - line and branch coverage* |
| `08a_vulnerabilities_profiling_comparison_cprofile_before.png` | *Omar Obeid – Vulnerability Management – Req 4 Profiling – before/after comparison and cProfile before optimization* |
| `08b_vulnerabilities_cprofile_after.png` | *Omar Obeid – Vulnerability Management – Req 4 Profiling – cProfile after optimization* |
| `08c_vulnerabilities_line_profile_before.png` | *Omar Obeid – Vulnerability Management – Req 4 Profiling – line_profiler before optimization* |
| `08d_vulnerabilities_line_profile_after.png` | *Omar Obeid – Vulnerability Management – Req 4 Profiling – line_profiler after optimization* |
| `08e_vulnerabilities_memory_profile.png` | *Omar Obeid – Vulnerability Management – Req 4 Profiling – memory_profiler (after)* |
| `11_notifications_make_help.png` | *Omar Obeid – Notification and Alert Management – Req 1 Build – make help - Makefile targets* |
| `12_notifications_make_build.png` | *Omar Obeid – Notification and Alert Management – Req 1 Build – make build - PyBuilder build successful* |
| `13_notifications_make_package.png` | *Omar Obeid – Notification and Alert Management – Req 1 Build – make package - wheel and sdist produced* |
| `14_notifications_generated_setup_py.png` | *Omar Obeid – Notification and Alert Management – Req 1 Build – contents of the generated setup.py* |
| `15_notifications_make_clean.png` | *Omar Obeid – Notification and Alert Management – Req 1 Build – make clean removes build output* |
| `16_notifications_make_test.png` | *Omar Obeid – Notification and Alert Management – Req 2 Pytest – make test - passed/failed/skipped counts* |
| `17_notifications_make_coverage.png` | *Omar Obeid – Notification and Alert Management – Req 4 Coverage – make coverage - line and branch coverage* |
| `18a_notifications_profiling_comparison_cprofile_before.png` | *Omar Obeid – Notification and Alert Management – Req 4 Profiling – before/after comparison and cProfile before optimization* |
| `18b_notifications_cprofile_after.png` | *Omar Obeid – Notification and Alert Management – Req 4 Profiling – cProfile after optimization* |
| `18c_notifications_line_profile_before.png` | *Omar Obeid – Notification and Alert Management – Req 4 Profiling – line_profiler before optimization* |
| `18d_notifications_line_profile_after.png` | *Omar Obeid – Notification and Alert Management – Req 4 Profiling – line_profiler after optimization* |
| `18e_notifications_memory_profile.png` | *Omar Obeid – Notification and Alert Management – Req 4 Profiling – memory_profiler (after)* |
| `19_notifications_tests_with_live_provider.png` | *Omar Obeid – Notification and Alert Management – Req 2 Pytest – tests against the live provider container - 41 passed* |
| `21_playbooks_make_help.png` | *Omar Obeid – Security Playbook and Response Automation – Req 1 Build – make help - Makefile targets* |
| `22_playbooks_make_build.png` | *Omar Obeid – Security Playbook and Response Automation – Req 1 Build – make build - PyBuilder build successful* |
| `23_playbooks_make_package.png` | *Omar Obeid – Security Playbook and Response Automation – Req 1 Build – make package - wheel and sdist produced* |
| `24_playbooks_generated_setup_py.png` | *Omar Obeid – Security Playbook and Response Automation – Req 1 Build – contents of the generated setup.py* |
| `25_playbooks_make_clean.png` | *Omar Obeid – Security Playbook and Response Automation – Req 1 Build – make clean removes build output* |
| `26_playbooks_make_test.png` | *Omar Obeid – Security Playbook and Response Automation – Req 2 Pytest – make test - passed/failed/skipped counts* |
| `27_playbooks_make_coverage.png` | *Omar Obeid – Security Playbook and Response Automation – Req 4 Coverage – make coverage - line and branch coverage* |
| `28a_playbooks_profiling_comparison_cprofile_before.png` | *Omar Obeid – Security Playbook and Response Automation – Req 4 Profiling – before/after comparison and cProfile before optimization* |
| `28b_playbooks_cprofile_after.png` | *Omar Obeid – Security Playbook and Response Automation – Req 4 Profiling – cProfile after optimization* |
| `28c_playbooks_line_profile_before.png` | *Omar Obeid – Security Playbook and Response Automation – Req 4 Profiling – line_profiler before optimization* |
| `28d_playbooks_line_profile_after.png` | *Omar Obeid – Security Playbook and Response Automation – Req 4 Profiling – line_profiler after optimization* |
| `28e_playbooks_memory_profile.png` | *Omar Obeid – Security Playbook and Response Automation – Req 4 Profiling – memory_profiler (after)* |
| `31_docker_compose_up_build.png` | *Omar Obeid – Services 7–9 – Req 3 Docker – docker compose up --build: images built and containers started* |
| `32_docker_images.png` | *Omar Obeid – Services 7–9 – Req 3 Docker – built images* |
| `33_docker_compose_ps_ports.png` | *Omar Obeid – Services 7–9 – Req 3 Docker – docker compose ps: containers healthy on ports 5107-5110* |
| `34_docker_logs.png` | *Omar Obeid – Services 7–9 – Req 3 Docker – container logs* |
| `35_docker_stop_restart_playbooks.png` | *Omar Obeid – Services 7–9 – Req 3 Docker – stop and restart of the playbooks container* |
| `36_docker_secnet_networking.png` | *Omar Obeid – Services 7–9 – Req 3 Docker – containers communicating on secnet* |
| `37_docker_volume_persistence.png` | *Omar Obeid – Services 7–9 – Req 3 Docker – data persists in the secir-data volume after the container is recreated* |
| `38_docker_no_secret_in_image.png` | *Omar Obeid – Services 7–9 – Req 3 Docker – no secret in the image; secrets mounted at /run/secrets* |
| `39a_dockerfiles.png` | *Omar Obeid – Services 7–9 – Req 3 Docker – Dockerfiles* |
| `39b_docker_compose_services_7_9.png` | *Omar Obeid – Services 7–9 – Req 3 Docker – docker-compose configuration for Services 7-9* |

The Postman screenshots (Req 5 and the three enhancements) still need to be taken. Run `postman/Omar_Obeid_Sprint2.postman_collection.json` in order, starting with folder 0.

## AI usage disclosure

I used an AI coding assistant (Claude) to help write and review code, tests and this draft. I reviewed every change, ran all builds, tests, containers and profiles myself, and every number above comes from my own runs.
