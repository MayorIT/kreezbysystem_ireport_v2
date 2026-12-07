# Incident Simulation — KZ-IR-2026-001

This produces **real** evidence for the incident report by actually running the
attack against your own Kreezby server. Nothing here is faked: the log rows,
timestamps and counts all come from real requests you can screenshot.

> Run `scripts/incident-sim.js` **only** against your own test server. It is an
> authorized self-test for the capstone assignment.

## 1. Before you run

- Use a **test copy** of the system (this `KreezbySystem_Testing` folder is fine),
  not the live site customers use.
- The server must be running **with MongoDB connected** — the evidence lives in
  the `security_log` collection in MongoDB. If the database is not connected, the
  login returns 410 and the script stops and tells you.

## 2. Run the attack

Open a terminal in the project folder:

```
node server.js
```

Then, in a **second** terminal in the same folder:

```
node scripts/incident-sim.js
```

(If your server runs on another address, pass it:
`node scripts/incident-sim.js http://localhost:3000`.)

The script will:

1. Create a throwaway weak staff account `staff_test_incident` still on the
   starter password `kreezby123`.
2. Guess usernames and show which ones the login confirms are real (401) vs fake (404).
3. Spray `kreezby123` across the confirmed accounts, changing the fake
   `X-Forwarded-For` address every request so the lockout never triggers.
4. Break into the weak account and read `/api/customer-orders` with the stolen
   session, reporting how many orders were exposed.
5. Print a **COPY THESE VALUES INTO YOUR INCIDENT REPORT** block.

## 3. Capture the evidence (screenshot these in real time)

1. **The terminal** running the script — the 404-vs-401 lines and the
   `*** SIGNED IN ***` line.
2. **MongoDB Atlas** → database `kreezby` → collection `security_log`,
   filtered by `{ "event": "login_failed" }`. These are the rows the run just
   created. Notice each has a different `ip` but the same `userAgent` — that is
   the spoofing.
3. **The staff portal** — open `/auth/log_in.html`, sign in as
   `staff_test_incident` / `kreezby123`, and open the Sales List and Stock Level
   pages. That is what the attacker saw.
4. (Optional) The server terminal window, showing the request activity.

## 4. Put the real numbers in the report

Take the values from the "COPY THESE VALUES" block (start/end time, duration,
total requests, failed attempts, distinct spoofed IPs, confirmed accounts,
compromised account, orders exposed) and replace the matching fields in the
incident report. They are now true for your run.

## 5. Clean up

- Delete the `staff_test_incident` staff account.
- If any real customer data was present, delete the simulation rows from
  `security_log` so only genuine records remain.

## Note on the fixes

The report lists mitigations as "Resolved / In progress". Those code changes in
`server.js` are **not made yet** — they are the recommendations. Either apply
them (and screenshot the before/after, e.g. the spray later returning 429), or
mark their status honestly as planned, before you submit.
