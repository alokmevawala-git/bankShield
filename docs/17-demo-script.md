# Demo script: 10 minutes

For the presentation on the Windows computer, with `BankShield-Demo.cmd`.

**Say at the beginning:** "The attack is played back as events. Nothing is attacked, and no real bank is involved."

## Before the audience arrives (15 minutes)

1. Connect the charger and the projector. Close other programs.
2. Have the phone with the authenticator app ready and charged.
3. Double-click `BankShield-Demo.cmd` in the main folder. The console opens in the browser.
4. Log in as `manager` with your password and the code from the phone. The first login ever shows a QR code; do this one at home, not in front of the audience.
5. Press Enter once in the black window and check that a new incident appears. This also fills the charts.
6. Open the backup recording in a second window and pause it.

## The demo

| Time | Do | Say |
|---|---|---|
| 0:00 | **Overview** | "A security team gets far more alerts than it can read. BankShield groups the alerts of one attack and adds up small risks. The most urgent incidents are at the top." |
| 1:00 | Black window: press **Enter** | "Now a customer account is taken over. The lab sends the events of this attack, mixed with ordinary customers." |
| 1:30 | **Events** | "Every row is one event of the bank application, for example a login or a transfer. Most of them are harmless." |
| 2:00 | **Alerts** | "The rules found these. Every alert says which rule raised it, why, and which attack technique it belongs to." |
| 3:00 | **Incidents**, choose the newest one marked Critical | "The alerts of the attack are one incident, not a list. The analyst opens one item." |
| 3:30 | *How the attack went*: click a step in the graph | "First password guessing, then the account is used. Each connection says why two alerts belong together." |
| 4:30 | *Timeline* and *Risk score* | "The score is not a secret. It lists what added to it and how much." |
| 5:15 | *Was this a real attack?* Choose real, add a note | "The decision of a person is stored with name and time." |
| 6:00 | **Blocked addresses** | "An address is blocked only after alerts from two different events, and never automatically when many people share it. The block ends after two hours." |
| 6:45 | **Audit log**, show the result of the check | "Every action is here. The rows are chained and signed, so a change is noticed. It is not prevented." |
| 7:30 | **Compliance** | "This shows which controls are supported, and also which are not met." |
| 8:00 | **Lab results** | "Does it work better than something simple? The first version did not beat grouping by address. The second did, but on attacks that I wrote myself. Adding up risk finds slow attacks that single alerts miss." |
| 9:30 | Back to **Overview** | "The limits: generated events, one author, one server. The next step is a test with attacks written by somebody else." |

Afterwards, type **Q** and Enter in the black window. This stops everything that the demo started.

## If something fails

| What you see | What to do |
|---|---|
| "Another program uses port ..." | Close the other program, or restart the computer. Then start the demo again |
| "BankShield is not set up yet" | Run the setup (see `README.md`). It needs the internet and some minutes, so do it at home |
| "... did not start" | The window names the reason or the folder `run` with the log files. Start the demo again once. If it fails again, show the recording |
| The code from the phone is refused | Set the time of phone and computer to automatic. Wait for the next code. After too many attempts wait 5 minutes or use another account |
| Phone lost or empty | `backend\.venv-win\Scripts\python scripts\mfa.py reset manager`, then log in and scan the new QR code |
| "The attack could not be played" | Press Enter again. The reason is in `run\demo.log`. Older incidents can still be shown |
| The new incident is not at the top | Reload the page, open **Incidents** and choose the newest one marked Critical |
| The browser shows nothing | Open `http://127.0.0.1:5173` by hand |
| The projector fails | Open `docs/how-it-works.pdf` on another computer, or explain with the printed page |
| No time to repair | Show the backup recording and say that it is a recording |

## Backup recording

A video of about two and a half minutes: a real run of this demo on a test copy, with captions, a red dot for the mouse and no sound. The file is `run/demo-recording.mp4`. It is not in Git because of its size, so copy it to a USB stick as well. Say that it is a recording when you show it.

## Questions that will come

- **"Is this a real attack?"** No. The lab generates events. Real requests were sent only to a deliberately weak demo bank in an isolated virtual machine, once for each campaign.
- **"How good is it?"** On attacks of my own better than simple grouping, with the second version. On public attack texts the rules find clearly fewer than on my own. Both numbers are in Chapter 5 of the thesis.
- **"Why no machine learning?"** Every decision must be explainable to an analyst, and simple rules were already hard to beat.
- **"Could a bank use it?"** Not as it is: one server process, no encrypted connections, and no test on real bank traffic.
