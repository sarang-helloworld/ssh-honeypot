# SSH Honeypot (Python)

A fake SSH server. It pretends to be a real computer that people can log into, but it is really just a trap. Every time someone connects, it writes down who they are, what username and password they tried, and what commands they typed.

Nothing they type is ever run. The "computer" is a stage set. It only prints pretend answers.

## Why I made this

Any computer you put on the internet gets hit by bots within hours. They try thousands of common passwords like `123456` and `admin`. I wanted to see what that looks like up close, and to learn how a network connection and the SSH login work underneath.

I made this while I was learning. I used Claude (an AI) to help write it and to explain the parts I didn't understand.

## What it does

1. Waits for connections (on port 2222 on my own laptop only).
2. Looks like a real OpenSSH server, so bots think it's real.
3. Writes down every login try: time, IP address, username, password.
4. Lets a visitor in if they use a very weak password (like `123456`), and gives them a fake command line.
5. Writes down every command they type.
6. Makes a report: the most common usernames, passwords, IP addresses and commands, and what time of day it's busiest.

## Picture

This is the report page. The data in this picture is **made up** by the `demo` command, not real attackers.

![dashboard](docs/dashboard.png)

## How to run it

You need Python 3 and one library.

```
python3 -m venv venv
source venv/bin/activate
pip install paramiko
python3 honeypot.py run
```

In a second terminal you can try to log in to it yourself:

```
ssh -p 2222 root@localhost
```

Type a wrong password first (it says no). Then `123456` gets you in.

To see what it caught:

```
python3 honeypot.py report
python3 honeypot.py report --html report.html
```

To try the report without waiting for visitors, make fake data:

```
python3 honeypot.py demo
python3 honeypot.py report --db demo.db --html demo.html
```

## Staying safe

- It only listens on my own laptop by default. Nobody on the internet can reach it.
- It never runs what visitors type. It only matches a few command names and prints pretend answers. `wget` and `curl` do nothing at all.
- Everything visitors type is saved as plain text only, and the report page escapes it, so a bad username can't break the page or the database.
- It limits how many people can connect at the same time, and how long a command can be.
- If I ever put it on the internet, it goes on a separate cheap server, never on my own computer or home network.

## What I learned

**It worked when I attacked myself.** I logged in from a second terminal, got rejected with a wrong password, got in with `123456`, typed some commands, and saw all of it in the report. That was the first time it felt real.

**Visitors can type anything, so I can't trust any of it.** A username could be a bit of code meant to break the page. So everything gets saved as plain text and escaped before it shows up in the report. I tested this with a fake `<script>` username and a fake SQL attack, and neither one did anything.

**My git, again:** _write here if anything went wrong when you pushed this one._

## What I'll try next

- Put it on a cheap cloud server and see what real bots do
- Add a map or a chart of attacks over time
- Use the real logs to teach a small program to spot strange behavior (my next ML project)
