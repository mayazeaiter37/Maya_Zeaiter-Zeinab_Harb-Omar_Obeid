# Sprint II Report — Maya Zeaiter (Services 1–3)

Services owned: **Service 1 Users and Identity Management**, **Service 2 Asset Management**, **Service 3 Incident Management**.
Professional enhancements: **MFA**, **Rate Limiting and Throttling**, **Secure Configuration Management**.

> Draft for the team's Word report. Every `[SCREENSHOT]` marks where a screenshot of Maya's own run goes, with the command to run and a ready caption. Numbers below come from runs on Maya's machine (macOS, Python 3.11.5, Docker 29.8). Re-take the screenshots yourself; do not use screenshots of source code.

---

## 3. Sprint II Overview (Maya Zeaiter)

Sprint II turns my three Sprint I services into independently buildable, testable and deployable units, and adds three security features.

* **Engineering work:** each service has its own folder (`services/users`, `services/assets`, `services/incidents`) with a PyBuilder `build.py`, a `Makefile`, a pytest suite, a `Dockerfile`, and a profiling script. The services share one SQLite database stored on a Docker volume.
* **Shared setup for the team:** I also built the shared pieces every student uses: `config.py`, `service_factory.py`, the error handlers in `common.py`, `testing_support.py`, `profiling_support.py` and the `docker-compose.yml` skeleton.
* **Enhancement 1, MFA:** TOTP second factor, enforced for administrators on sensitive operations.
* **Enhancement 2, rate limiting:** limits on login, registration, MFA and incident creation.
* **Enhancement 3, secure configuration management:** no secrets in source code or images, plus a signing-key rotation procedure.

---

## 4. PyBuilder and Makefile (Maya Zeaiter)

**PyBuilder (`services/<svc>/build.py`)** sets:

* **Metadata:** name `secir-<svc>-service`, version 2.0.0, author, summary, licence and URL.
* **Dependencies:** runtime dependencies from `requirements.txt`; build dependencies `pytest` and `pyotp`.
* **Plugins:** `python.core`, `python.install_dependencies`, `python.distutils` and `pypi:pybuilder_pytest`.

There is one custom task, `stage_sources`. It copies the service module, `service_app.py`, `schema.sql` and the shared modules it imports into `src/main/python`, so each service is packaged on its own without duplicating code in git.

The default task chain is `stage_sources → install_dependencies → run_unit_tests → publish`. PyBuilder runs the tests in its own virtualenv (`target/venv/test`), then builds an sdist and a wheel in `target/dist/`.

| Makefile target | Purpose |
|---|---|
| `help` | List targets |
| `install` | Create `.venv` if missing; install runtime + dev requirements |
| `build` | Run PyBuilder (`pyb`) |
| `test` | `pytest -v tests` |
| `coverage` | pytest-cov line + branch coverage (terminal + `htmlcov/`) |
| `profile` | cProfile + line_profiler + memory_profiler workload |
| `run` | Run the service alone (5101 / 5102 / 5103) |
| `package` | Copy wheel and sdist to `dist/` |
| `docker-build`, `docker-up`, `docker-logs`, `docker-restart`, `docker-down` | Image and container management |
| `clean` | Remove `target/`, `src/`, `dist/`, caches, coverage files |

**Results:**

| Service | Tests during build | Result |
|---|---|---|
| users | 59 passed | BUILD SUCCESSFUL |
| assets | 33 passed | BUILD SUCCESSFUL |
| incidents | 34 passed | BUILD SUCCESSFUL |

The first build takes about 3 minutes, because PyBuilder creates its virtualenvs. Later builds take 15–30 s.

**Screenshots to take for each service:**

* `[SCREENSHOT]` `cd services/users && make help`
  Caption: *Maya Zeaiter – Users and Identity Management – Req 1 Build – Makefile targets*
* `[SCREENSHOT]` `make build`, showing the end of the output (`BUILD SUCCESSFUL`, task list, tests passed)
  Caption: *Maya Zeaiter – Users and Identity Management – Req 1 Build – PyBuilder build succeeded*
* `[SCREENSHOT]` `ls target/dist/*/dist` and `unzip -l target/dist/*/dist/*.whl`
  Caption: *Maya Zeaiter – Users and Identity Management – Req 1 Build – generated wheel and sdist contents*
* `[SCREENSHOT]` `make clean && ls`
  Caption: *Maya Zeaiter – Users and Identity Management – Req 1 Build – clean target*
* Repeat the four screenshots for `services/assets` and `services/incidents`.

---

## 5. Pytest (Maya Zeaiter)

**Strategy:** the tests run against a controlled test configuration:

* `APP_ENV=testing`, and the developer's `.env` is ignored.
* A seeded template database is built once in a temp folder. Each test gets a fresh copy of it through the `db_path` fixture, so tests never touch `security_system.db`.
* The `Api` helper mints role tokens with the app's own signing key.
* Unit tests check validation and business rules. API tests check success and failure paths.

| Service | Test functions | Cases (with parametrize) | Result | Coverage (line + branch) |
|---|---|---|---|---|
| Users (+ MFA, rate limit, config) | 38 | 59 | 59 passed, 0 failed, 0 skipped | users_service 93%, mfa 95%, rate_limit 95%, config 79% (total 90%) |
| Assets | 19 | 33 | 33 passed | assets_service 100% |
| Incidents | 19 | 34 | 34 passed | incidents_service 98% |

Representative tests:

* **Users:**
  * `test_password_policy` (parametrized boundaries)
  * `test_require_fields_raises_with_every_missing_field` (`pytest.raises(ApiError)`)
  * `test_tampered_and_expired_tokens_are_401`
  * `test_database_unavailable_is_503`
  * `test_mfa_login_flow_success_failure_and_replay`
  * `test_login_rate_limit_blocks_sixth_attempt`
  * `test_key_rotation_keeps_old_tokens_valid`
  * `test_production_requires_secret_key` (`pytest.raises(ConfigError)`)
* **Assets:**
  * `test_validate_asset_raises_for_bad_choices`
  * `test_get_asset_includes_owner_and_related_incidents`
  * `test_delete_asset_requires_mfa_when_enforced`
* **Incidents:**
  * `test_status_flow_next_status` (business rule Open → Under Investigation → Mitigated → Resolved → Closed)
  * `test_full_lifecycle_and_invalid_jump`
  * `test_assign_creates_notification`
  * `test_create_incident_rate_limited_per_user`

The Sprint I suite (`python -m pytest tests`) still passes: 49 passed.

**Screenshots to take:**

* `[SCREENSHOT]` `make test` in each service folder
  Caption: *Maya Zeaiter – Incident Management – Req 2 Pytest – 34 passed, 0 failed, 0 skipped*
* `[SCREENSHOT]` `make coverage`
  Caption: *Maya Zeaiter – Asset Management – Req 2 Pytest – coverage report*

---

## 6. Docker (Maya Zeaiter)

* **Images:** each image is built from the project root with `python:3.11-slim`, pinned requirements and only the modules that service needs.
  * The process runs as the non-root user `appuser` (uid 10001) under gunicorn (1 worker, 4 threads).
  * A `HEALTHCHECK` calls `/`.
  * `APP_ENV=production`.
* **No secrets in images:** `docker inspect` lists no `SECRET_KEY` in the image environment. The key is mounted at run time as the Docker secret `/run/secrets/secret_key`.
* **Ports:** `5101→5000` (users), `5102→5000` (assets), `5103→5000` (incidents).
* **Network `secnet`:** containers reach each other by service name. For example, from inside incidents-service, `http://users-service:5000/` answers. A token issued by users-service is accepted by the assets and incidents services because they share the signing-key secret.
* **Volume `secir-data` mounted at `/data`:** this holds the SQLite file. An asset created before `docker compose rm -sf assets-service` was still there after the container was recreated.
* **`db-init`:** a one-shot job that creates the tables and seeds data with passwords from `.env` (`SEED_PASSWORD_*`). The services start only after it exits successfully (`service_completed_successfully`).

**Screenshots to take:**

* `[SCREENSHOT]` `docker compose up -d --build`
  Caption: *Maya Zeaiter – Services 1–3 – Req 3 Docker – images built and containers started*
* `[SCREENSHOT]` `docker compose ps`, showing `(healthy)` and the port mappings
  Caption: *… – container status and port mapping*
* `[SCREENSHOT]` `docker compose logs users-service --tail 20`
  Caption: *… – container logs*
* `[SCREENSHOT]` `cd services/users && make docker-restart`
  Caption: *… – stopping and restarting the container*
* `[SCREENSHOT]` `docker network inspect secir_secnet`, and `docker compose exec incidents-service python -c "import urllib.request;print(urllib.request.urlopen('http://users-service:5000/').read())"`
  Caption: *… – containers communicating on secnet*
* `[SCREENSHOT]` Persistence: create an asset, then `docker compose rm -sf assets-service && docker compose up -d assets-service`, then GET the asset again
  Caption: *… – data persists in the secir-data volume*
* `[SCREENSHOT]` `docker inspect secir/users-service:2.0.0 --format '{{json .Config.Env}}'`
  Caption: *… – no secret in the image environment*
* `[SCREENSHOT]` Screenshot of the Dockerfile and compose files as files, not as proof of execution
  Caption: *… – generated configuration files*

---

## 7. Profiling and optimization (Maya Zeaiter)

**Workload** (`make profile`, `profiling_support.py`):

* **Data set:** a deterministic throw-away database with 2,000 users, 1,000 assets and 5,000 incidents.
* **Requests:** real service code is called through the Flask test client as a Security Administrator. Same workload before and after.
* **Measurements:** wall time is the median of 5 runs (3 for incidents). cProfile, line_profiler and memory_profiler (RSS) are each run once, plus tracemalloc for peak Python allocations.
* **Environment:** macOS, Python 3.11.5.
* **Output:** results are saved to `services/<svc>/profiling/results/{before,after}/` (`cprofile.txt`, `cprofile.prof`, `line_profile.txt`, `memory_profile.txt`, `summary.json`), with a `comparison.txt` next to them.

### Optimization 1: Users, `GET /users` (20 × list of 2,000 users + 200 × get by username)

* **Finding:**
  * cProfile showed `dataclasses.asdict` → `_asdict_inner` → `copy.deepcopy` taking 2.48 s of 3.45 s.
  * line_profiler put 99.3% of `User.to_dict` time on the line `data = asdict(self)`.
* **Fix:** `shallow_dict()` builds a flat field→value dict with cached field names. It is safe because the entities hold only flat str/int/None values.

| Metric | Before | After | Change |
|---|---|---|---|
| Median wall time | 1143.7 ms | 709.1 ms | −38.0% |
| Function calls | 6,503,805 | 996,405 | −84.7% |
| cProfile total time | 3446.7 ms | 1007.2 ms | −70.8% |
| Peak Python allocations | 4.66 MiB | 4.65 MiB | −0.2% |
| Peak RSS | 90.5 MiB | 93.2 MiB | +3.0% (noise) |

### Optimization 2: Assets, `GET /assets/<id>` (200 requests, 100 related incidents each)

* **Finding:**
  * line_profiler showed 76.9% of `_with_relations` time on `incidents.search(...)`.
  * That call runs `SELECT *`, including the long description, and builds a full `Incident` object per row, only for the view to keep 4 fields.
* **Fix:** `IncidentRepository.summaries_for_asset()` selects only `incident_id, title, severity, status` and returns plain dicts.

| Metric | Before | After | Change |
|---|---|---|---|
| Median wall time | 735.5 ms | 622.7 ms | −15.3% |
| Function calls | 340,003 | 288,803 | −15.1% |
| cProfile total time | 886.6 ms | 757.4 ms | −14.6% |
| Peak Python allocations | 0.19 MiB | 0.19 MiB | 0% |

The gain is modest: the query still scans the incidents table, because there is no index on `asset_id`. Indexing is left to the team's Database Indexing enhancement.

### Optimization 3: Incidents, `GET /incidents` (5 × list of 5,000 incidents)

* **Finding:** an N+1 problem.
  * `_present()` called `_username()` twice per incident, and each call ran `users.get_by_id`, which opens a new SQLite connection.
  * That is 50,000 extra queries; line_profiler showed 99.9% of time on that line.
  * cProfile showed 50,010 `sqlite3.connect` calls costing 4.5 s on their own.
* **Fix:** `UserRepository.usernames_for(ids)` loads all needed usernames in one `IN (...)` query, chunked under SQLite's parameter limit, and `_present` looks names up in that dict.

| Metric | Before | After | Change |
|---|---|---|---|
| Median wall time | 21,137 ms | 399 ms | −98.1% |
| Function calls | 5,681,848 | 567,248 | −90.0% |
| cProfile total time | 22,913 ms | 543 ms | −97.6% |
| Peak Python allocations | 11.77 MiB | 12.44 MiB | +5.7% |
| Peak RSS | 109.5 MiB | 124.4 MiB | +13.6% |

Memory went up slightly, because the username map and all rows are held at once. This is the expected trade-off: CPU and time improved, memory did not, and I do not claim a memory gain.

**Limitations:**

* The measurements are single-machine and in-process (Flask test client, not HTTP), and SQLite is a local file.
* RSS is noisy at this scale.
* The line and memory profilers add overhead, so only their relative numbers are meaningful.

**Screenshots to take for each service:**

* `[SCREENSHOT]` `make profile`, showing the summary JSON
* `[SCREENSHOT]` `head -40 profiling/results/before/cprofile.txt` and the same for `after`
* `[SCREENSHOT]` the hot lines in `profiling/results/before/line_profile.txt` and in `after`
* `[SCREENSHOT]` `profiling/results/before/memory_profile.txt`
* `[SCREENSHOT]` `cat profiling/results/comparison.txt`
* `[SCREENSHOT]` the coverage report (see section 5)
* Captions follow the pattern *Maya Zeaiter – Incident Management – Req 4 Profiling – cProfile before optimization*.

---

## 8. HTTP status codes (Maya Zeaiter)

* **Response body:** every error has the same shape: `{"status": "error", "message", "developer", "errors"?}`.
* **Where errors are handled:** `register_error_handlers()` in `common.py` maps:
  * `ApiError` to its own code,
  * `IntegrityError` to 409,
  * database-unavailable `OperationalError` to **503** with `Retry-After`,
  * Werkzeug HTTP errors (404/405) to their code,
  * anything else to **500**.

**How unexpected errors stay safe:**

* The client receives only "Internal server error. The error has been logged" and a random `error_id`.
* The full traceback is written to the server log with the same id. No stack trace, file path, SQL or secret reaches the client.
* The fault-injection demo even raises an exception containing a fake file path, and the response does not include it.
* Integrity-error details (constraint names) were also removed from the response body in Sprint II.

| Code | Service 1 example | Service 2 example | Service 3 example |
|---|---|---|---|
| 400 | register with missing fields / malformed JSON | invalid IP and asset type | status jump Open → Resolved |
| 401 | no token, invalid token, wrong password | no token | no token |
| 403 | analyst lists users; suspended login | regular user creates asset | analyst creates incident |
| 404 | `/users/ghost_user` | `/assets/9999` | `/incidents/9999` |
| 500 | `X-Fault-Inject: 500` on local dev server | same | `GET /incidents` with the header |
| 503 | DB unreachable | `docker exec secir-assets chmod 000 /data` → 503, `chmod 755` → 200 | `X-Fault-Inject: 503` |

**Difference between the codes:**

* **400:** the request itself is wrong.
* **401:** we don't know who you are.
* **403:** we know who you are, but you may not do this.
* **404:** the thing doesn't exist.
* **500:** our bug.
* **503:** a dependency (the database) is temporarily down. Retrying later may work.

**Demo setup:** all requests are in `postman/Maya_Zeaiter_Sprint2.postman_collection.json`, folders 1–4 (44 requests). Before the screenshots, I replayed the collection's requests with a script against the running containers: 44 of 44 returned the expected code. Folder 4 needs the local server:

```bash
cd services/incidents && APP_ENV=development ENABLE_FAULT_INJECTION=true SERVICE_PORT=5150 ../../.venv/bin/python service_app.py
```

**Screenshots to take:**

* `[SCREENSHOT]` one Postman screenshot per code per service, showing the request, the response body and the status
  Caption: *Maya Zeaiter – Asset Management – Req 5 Status codes – 503 when the database volume is unreadable*

---

## 9. Professional Enhancement 1: Multi-Factor Authentication (Owner: Maya Zeaiter, Service 1; enforced in Services 1–2)

**Design:**

* **Algorithm:** TOTP (RFC 6238, 6 digits, 30 s, `pyotp`), accepting ±1 step of clock drift.
* **Storage:** secrets are stored in the new table `user_mfa`. Enrollment is pending until the first code is verified.
* **Replay protection:** `last_used_step` rejects reuse of a code.
* **Two-step login:**
  * The password step returns a signed 5-minute `mfa_token`, not an access token.
  * The second step returns an access token whose `mfa` claim is `true`.
* **Enforcement:** `require_mfa` / `check_mfa` block a Security Administrator whose token has no `mfa` claim from:
  * `DELETE /users/{id}`,
  * role or account-status changes,
  * `DELETE /assets/{id}`.
* **Audit and abuse protection:** all MFA events are audit-logged (`MFA_ENROLLMENT_STARTED`, `MFA_ENABLED`, `MFA_FAILED`, `LOGIN_MFA_PENDING`, `MFA_REQUIRED`, `MFA_DISABLED`), and MFA endpoints are rate-limited.

**Demonstration** (Postman folder 5, with TOTP codes computed in the pre-request scripts):

1. Delete an asset without MFA → **403** `{"errors": {"mfa": "required"}}`.
2. Setup → **201** with the secret and the `otpauth://` URI.
3. Wrong code → **401**. Correct code → **200**.
4. Login → `mfa_required: true` with no token.
5. Wrong code → **401**. Correct code → **200**, `mfa_verified: true`. Same code again → **401** (replay).
6. Delete the asset with the MFA token → **200**.
7. Disable → **200**.

**Screenshots to take:**

* `[SCREENSHOT]` each of the steps above in Postman
* `[SCREENSHOT]` the audit-log rows (`SELECT * FROM logs WHERE action_performed LIKE 'MFA%'`)

**Limitations:**

* The TOTP secret is stored unencrypted in SQLite. Encryption is a separate enhancement.
* There are no recovery codes. A lost device needs an admin to delete the `user_mfa` row.

---

## 10. Professional Enhancement 2: Rate Limiting and Throttling (Owner: Maya Zeaiter, Services 1 and 3)

**Design:** an in-memory sliding-window limiter (`rate_limit.py`), configured as `"<count>/<seconds>"` from the environment.

| Endpoint | Default | Key |
|---|---|---|
| `POST /users/login` | 5/60 | client IP + username |
| `POST /users/register` | 5/60 | client IP |
| `POST /users/mfa/verify`, `/users/login/mfa`, `/users/mfa/disable` | 5/60 each | client IP |
| `POST /incidents` | 10/60 | authenticated user |

* **Headers:** responses carry `X-RateLimit-Limit` and `X-RateLimit-Remaining`.
* **Rejection:** returns **429** with `Retry-After` and writes a `RATE_LIMIT_EXCEEDED` audit log entry.
* **Correct password while blocked:** still rejected until the window passes, so brute force cannot "get lucky".

**Demonstration:**

* Failed logins 1–5 → 401, the 6th → 429 with `Retry-After: 60`. Postman folder 6 loops automatically in the Collection Runner. Wait 60 s before taking the screenshot, so earlier logins don't count.
* With the limit changed to 2/60, the 3rd request → 429 (configurable limit; covered by the pytest test).
* Another IP or user is not affected.

**Screenshots to take:**

* `[SCREENSHOT]` the 401 response with headers, the 429 response with headers, and the `RATE_LIMIT_EXCEEDED` log rows

**Limitations:**

* Counters are per process. Restarting a container resets them, and several replicas would each count separately; Redis would fix both.
* `X-Forwarded-For` is trusted, which assumes a trusted proxy in front.

---

## 11. Professional Enhancement 3: Secure Configuration Management (Owner: Maya Zeaiter, all services)

**Design (`config.py`):**

* **Lookup order:** environment variable → `NAME_FILE` (Docker secret) → `.env.<APP_ENV>` → `.env`. The `.env` files and `secrets/` are git-ignored; only `.env.example` is committed.
* **Production refuses to start when:**
  * `SECRET_KEY` is missing,
  * it is shorter than 32 characters or a known weak value,
  * or fault injection is enabled.
* **Development without a key:** uses a random per-run key instead of the old hard-coded `dev-secret-change-me`, which was removed from `app.py`.
* **Seed passwords:** come from `SEED_PASSWORD_*`. Production seeding refuses without them.
* **Masked output:** `python config.py --check` prints the configuration with every secret replaced by a SHA-256 fingerprint.

**Credential replacement procedure** (`scripts/rotate_secret.py`):

1. `--init` creates `secrets/secret_key.txt`.
2. A plain run (no flag) moves the current key to `secret_key_previous.txt` and creates a new one. Then `docker compose restart`.
   * Tokens are signed with the new key, and tokens signed with the old key are still accepted (itsdangerous key list).
3. `--finish` (after the 8 h token lifetime) empties the previous key, then restart.

**Verified run on the containers:**

| Stage | Old token | New token |
|---|---|---|
| Before rotation | 200 | – |
| During rotation | 200 | 200 |
| After `--finish` | **401** | 200 |

**Screenshots to take:**

* `[SCREENSHOT]` `python config.py --check`
* `[SCREENSHOT]` the rotation steps with the curl status codes
* `[SCREENSHOT]` `git check-ignore -v .env secrets/secret_key.txt`
* `[SCREENSHOT]` a production start without a key failing: `APP_ENV=production SECRET_KEY= python -c "import config; config.load_config()"` → ConfigError
* `[SCREENSHOT]` `docker inspect` showing no secret in the image

**Limitations:** file-based secrets, not a vault. The key is readable by anyone with access to the Docker host.

---

## 12. Limitations and lessons learned (Maya Zeaiter)

* **SQLite:** one SQLite file shared by several containers works on one host (busy timeout 5 s), but it is not a real multi-host database. PostgreSQL would be next.
* **Rate limits** are in memory (see 10).
* **MFA** secrets are not encrypted, and there are no recovery codes.
* **PyBuilder** packages a copy of the shared modules into each service's wheel. A shared internal library package would avoid that.
* **Lesson:** profiling found the real problem (N+1 queries, 98% of the time) where guessing would not have.

## 13. References

* Flask 3.1, Werkzeug 3.1, itsdangerous 2.2 (key rotation)
* pyotp 2.12 (RFC 6238 TOTP)
* python-dotenv 1.2
* gunicorn 27
* PyBuilder 0.13 + pybuilder_pytest
* pytest 9.2, pytest-cov 7.1, coverage.py 7.18
* line_profiler 5.1, memory_profiler 0.61, cProfile/pstats, tracemalloc
* Docker 29.8 / Docker Compose (secrets, volumes, networks, healthchecks)
* Postman
* RFC 6238 (TOTP), RFC 6585 (HTTP 429), RFC 9110 (HTTP semantics)

## AI usage disclosure

Claude (Anthropic) was used to help write the Sprint II code, tests, build and Docker files, and this draft. All commands were run, and all results measured, on my own machine. I reviewed the code and re-ran the tests and the profiling myself.
