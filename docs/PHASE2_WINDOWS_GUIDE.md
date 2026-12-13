# Checking Phase 2 on Windows: a step-by-step guide for Docker beginners

You do not need to know Docker. You will install two free programs, copy the project, and run **one command**. That command builds everything, starts ShipGate on your computer, scans a deliberately insecure practice app, and prints **PASS** or **FAIL**.

Expect about 1 hour the first time. Most of it is waiting for downloads. You need about 15 GB of free disk space and a stable internet connection.

## Docker in four sentences

- An **image** is a ready-to-run package of a program and everything it needs, like an installer that never changes.
- A **container** is one running copy of an image. It is walled off from the rest of your computer, and ShipGate throws each one away when it finishes.
- A **volume** is a storage folder that Docker manages, for example the database files or the vulnerability lists.
- **Docker Compose** starts several containers together: database, cache, API, worker and website.

ShipGate uses containers so that every scanner runs locked in a box with limited memory and no internet.

---

## Step 1: Install Ubuntu inside Windows (WSL)

The project's scripts are Linux scripts. Windows can run Linux in a window through a built-in feature called WSL.

1. Click **Start**, type **PowerShell**, right-click **Windows PowerShell** and choose **Run as administrator**.
2. Paste this and press Enter:
   ```
   wsl --install -d Ubuntu-24.04
   ```
3. **Restart your computer** when it asks.
4. After the restart, an **Ubuntu** window opens by itself. If it doesn't, find **Ubuntu** in the Start menu. Choose a username and password. The password won't show while you type; that is normal. Remember it.

From now on, **"the Ubuntu window"** means this black terminal window. Every command below goes there, not in PowerShell.

## Step 2: Install Docker Desktop

1. Download **Docker Desktop for Windows** from https://www.docker.com/products/docker-desktop/ and install it with the default options. Keep "Use WSL 2" ticked.
2. Open **Docker Desktop**. Accept the terms. You can skip signing in.
3. Click the **gear icon (Settings)**, then **Resources**, then **WSL integration**. Turn on the switch next to **Ubuntu-24.04**, then click **Apply & restart**.
4. Wait until the bottom-left corner says **Engine running**. Docker Desktop must stay open whenever you use ShipGate.

## Step 3: Install the small tools ShipGate's script uses

In the **Ubuntu window**, paste this. It asks for the Ubuntu password from Step 1.

```bash
sudo apt update && sudo apt install -y git curl python3 openssl nodejs
```

Check that Docker is reachable from Ubuntu:

```bash
docker version
```

You should see two sections, **Client** and **Server**. If you see *"Cannot connect to the Docker daemon"*, go back to Step 2.3 and make sure Docker Desktop shows "Engine running".

## Step 4: Copy the project onto your computer

In the **Ubuntu window**:

```bash
git clone https://github.com/KolliKoteswararao/ShipGate.git ~/shipgate
cd ~/shipgate
git checkout phase-2
```

If the repository is private, git asks for a username and password. Enter your GitHub username. For the password, paste a **personal access token**: GitHub, then Settings, then Developer settings, then Personal access tokens, then **Generate new token**, with the **repo** scope ticked. Your normal GitHub password won't work here.

> Keep the project inside Ubuntu (`~/shipgate`), not in a Windows folder like `C:\Users\...`. Scripts break when Windows changes their line endings.

## Step 5: Run the check (one command)

```bash
cd ~/shipgate
bash scripts/phase2-verify.sh
```

You will see 8 numbered steps:

| Step | What it does | First run |
|---|---|---|
| 1/8 | Checks the tools are installed and Docker is running | seconds |
| 2/8 | Creates `.env` (your private settings) with new random passwords | seconds |
| 3/8 | Builds the two scanner images and prints the 5 scanner versions | 5–15 min |
| 4/8 | Saves local test settings | seconds |
| 5/8 | Downloads the vulnerability databases, about 2 GB | 5–20 min |
| 6/8 | Builds and starts ShipGate: database, cache, API, worker, website | 5–15 min |
| 7/8 | Sets up the database tables | seconds |
| 8/8 | Scans the insecure practice app and checks the results | about 1 min |

It is working as long as text keeps appearing or nothing has printed STOPPED. Leave it alone while it runs.

### What success looks like

The end of the output lists all 19 checks, then a PASS line:

```
  # 1 api_keys           fail  critical findings=7
  # 2 env_vars           fail  critical findings=3
  ...
  #18 git_secrets        fail  critical findings=3
  #19 full_audit         fail  info     findings=1
  score=0 grade=F launch_blocked=True findings=74
PASS: all 19 checks streamed and every planted flaw was flagged; no PII stored
```

**"fail" and grade F are the correct result here.** The practice app was built with one security hole per check on purpose. PASS means ShipGate caught every one of them.

You can send me a screenshot of the PASS line, or copy the last 30 lines.

## Step 6 (optional): Look at a scan yourself

The script prints a `scan_id`. In your normal Windows browser, open:

```
http://localhost:8080/api/v1/scans/PASTE-THE-SCAN-ID-HERE
```

You'll see the raw results: each finding's title, a plain-English impact, and the fix.

## Stopping and starting later

Stop everything. Your data is kept:

```bash
cd ~/shipgate && docker compose -f infra/docker-compose.yml --env-file .env down
```

Run the check again later. It is much faster the second time:

```bash
cd ~/shipgate && bash scripts/phase2-verify.sh
```

## If something goes wrong

The script stops with a red **STOPPED:** message that says what to do. Common cases:

| You see | Fix |
|---|---|
| `Docker is not running` | Open Docker Desktop and wait for "Engine running" |
| `'node' is not installed` (or git, curl…) | Redo Step 3 |
| `permission denied ... docker.sock` | Docker Desktop Settings, then Resources, then WSL integration: turn on Ubuntu-24.04, then click Apply & restart |
| `port is already allocated` / `address already in use` | Another program uses port 8080, 3000, 5432, 6379, 4000 or 9418. Close it, for example a local PostgreSQL, or restart Windows |
| `fixture server did not start on port 4000` | Something already uses port 4000; close it and re-run |
| A download fails or times out | Check your internet connection and run the same command again; finished parts are reused |
| `FAIL:` at the end | Copy everything from `FAIL:` down and send it to me |

For anything else, copy the last 30 lines of the Ubuntu window and send them to me.

## What the script changes on your computer

- It creates `~/shipgate/.env` with random passwords. That file is ignored by git; never share or commit it.
- It downloads Docker images and creates Docker volumes, including about 2 GB of vulnerability data.
- It writes development-only settings that let ShipGate scan the practice app on your own machine. The server refuses these settings if they ever reach production.

To remove everything later: Docker Desktop, then **Troubleshoot** (bug icon), then **Clean / Purge data**. Then delete the `~/shipgate` folder.
