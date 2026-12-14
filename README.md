# PhishGuard (v2)

A small Python program that checks your emails and flags the ones that look like phishing.
It connects to your inbox (Gmail, Outlook, Yahoo, iCloud) **read-only**: it never deletes,
moves, sends or marks anything as read.

Each email gets a score from 0 to 100 and a plain-English list of reasons:

```
[LIKELY PHISHING] score 100/100  |  URGENT: Your account has been suspended
    from: PayPal Security <security@paypa1-support.xyz>
    - A link shows 'www.paypal.com' but actually goes to '192.168.44.10'.
    - The sender failed the DMARC check ...
    - The sender domain paypa1-support.xyz looks like paypal, but isn't an official paypal domain.
```

0–24 = looks safe, 25–49 = suspicious, 50+ = likely phishing.

## What it checks

- **Sender:** failed SPF/DKIM/DMARC checks, a brand name ("PayPal") sent from a non-PayPal
  address, lookalike domains (`paypa1`, `arnazon`), replies redirected to another domain,
  your own username used as the sender name ("jsmith42" <x@random.biz>), and
  random-looking throwaway domains (`ksdzlgveyznf.us`).
- **Links:** link text that shows one site but goes to another, raw IP addresses, URL
  shorteners, free hosting services anyone can upload to (`storage.googleapis.com`,
  `netlify.app`…), scam-heavy domain endings (`.xyz`, `.top`, `.click`…), disguised domains.
- **Wording:** urgency and threats, requests for passwords, SSNs or payment, "Dear customer".
- **Trust:** mail that passes Gmail's sender checks (DMARC) from a brand's real domain
  gets its score lowered.
- **Attachments:** risky file types (`.exe`, `.html`, `.iso`, macros) and double
  extensions like `invoice.pdf.exe`.

The report-only commands need nothing but Python. Automatic mode adds one small package,
`keyring`, which `install.bat` installs for you.

## Setup on Windows (automatic mode, no terminal)

PhishGuard can check your Gmail every few minutes in the background and **move
likely-phishing emails into a Gmail folder called `PhishGuard`**. Nothing is ever deleted.

### 1. Install Python
Get Python 3.10 or newer from https://www.python.org/downloads/ (tick "Add Python to PATH"
if the installer asks).

### 2. Make a Gmail App Password
Gmail won't let programs sign in with your normal password. Make a separate one:

1. Turn on 2-Step Verification: https://myaccount.google.com/signinoptions/twosv
2. Go to https://myaccount.google.com/apppasswords, type `PhishGuard`, click **Create**,
   and copy the 16-letter password.

Never share it or paste it into a chat. You can delete it on that page any time to cut off access.

### 3. Double-click `install.bat`
It installs one small helper package (`keyring`, for saving your password safely), puts a
**PhishGuard** shortcut on your Desktop and opens the PhishGuard window.

If Windows shows "Windows protected your PC", click **More info › Run anyway**
(it says that about any downloaded .bat file).

### 4. In the PhishGuard window
Enter your Gmail address, paste the App Password, and click **Save and turn on**.
That's it. PhishGuard now:

- checks your Inbox every 5 minutes while you're signed in to Windows, even with the window closed;
- the first time, checks your 50 newest emails; after that, only new ones;
- moves **likely phishing** (score 50+) to the `PhishGuard` folder in Gmail;
- leaves **suspicious** (25–49) in your Inbox, unless you tick "Also move suspicious emails".

Your App Password is kept in **Windows Credential Manager**, not in a file.

### Everyday use
- **Open the folder in Gmail** to see what was moved. In Gmail it's in the left menu
  under the label `PhishGuard` (you may need to click **More**).
- **Wrong call?** Drag the email back to your Inbox. PhishGuard remembers and won't move it again.
- **See what was moved (log)** shows each moved email and why.
- **Scan now** checks right away. **Turn off** stops the background checks.

### Uninstall
Double-click `uninstall.bat`. It turns off the background checks and removes the saved
password, settings, log and Desktop shortcut. Your emails aren't touched; the `PhishGuard`
label stays in Gmail until you remove it there. Then you can delete this folder.

## Terminal commands (optional)

Windows users type `py` where it says `python3`. Run these in this folder.

```
python3 -m phishguard inbox                     # report only, moves nothing
python3 -m phishguard auto --dry-run            # show what automatic mode would move
python3 -m phishguard auto                      # one automatic scan with saved settings
python3 -m phishguard window                    # open the PhishGuard window
```

The `inbox` command asks for your App Password each time. The prompt stays blank
while you type or paste. That's normal. On Windows you can set it once per PowerShell window:

```
$env:PHISHGUARD_EMAIL = "you@gmail.com"
$env:PHISHGUARD_APP_PASSWORD = "abcd efgh ijkl mnop"
py -m phishguard inbox
```

### More report-only commands

```
python3 -m phishguard inbox --limit 50          # check the newest 50 emails
python3 -m phishguard inbox --unread            # only unread emails
python3 -m phishguard inbox --all               # also list the safe ones
python3 -m phishguard inbox --folder "[Gmail]/Spam"
python3 -m phishguard file samples/*.eml        # check saved email files
python3 -m phishguard paste                     # paste one email's source
python3 -m phishguard inbox --json              # machine-readable output
```

To check one Gmail message by hand: open it, click **⋮ › Show original › Copy to clipboard**,
then run `python3 -m phishguard paste`, paste, and press Ctrl+D (Windows: Ctrl+Z then Enter).

## Tests

```
python3 -m unittest discover tests      # Windows: py -m unittest discover tests
```

## Limits

- It's rule-based, so it can miss well-made phishing and sometimes flag newsletters whose
  tracked links show one site and go to another. Treat "suspicious" as "look closer".
- Automatic mode is set up for Windows. The report-only commands work on Mac and Linux too.
- Automatic mode checks the Inbox only, not other folders.
- Brand checks cover about 20 well-known brands; add more in `BRANDS` in `phishguard/detector.py`.

## Ideas for later

- A pop-up notification when something is moved.
- A trained machine-learning model on a public phishing dataset, mixed with these rules.

## Standalone app (no Python needed for visitors)

`build_exe.bat` turns PhishGuard into a single `PhishGuard.exe` with Python built in
(using PyInstaller). Run it on a Windows PC that has Python. It creates
`dist\PhishGuard-Windows.zip` (the .exe plus a START HERE note) to put on a website.

The .exe installs itself the first time it's opened: it copies itself to
`%LOCALAPPDATA%\PhishGuard`, adds Desktop and Start menu shortcuts, and the
background scan runs `PhishGuard.exe --background`. Uninstall from
Start menu > Uninstall PhishGuard.

The .exe isn't code-signed, so Windows SmartScreen shows "Windows protected your PC"
until enough people have downloaded it, or until it's signed with a code-signing certificate.
