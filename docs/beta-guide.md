# P2PC beta: a guide for testers

Thank you for testing P2PC. P2PC turns your own Windows PCs into a small private cloud that you use from your phone:
a **private chat** with an AI model that runs on your PC, and **transcription** of audio recordings. Your
conversations and recordings stay on your PCs and your phone. There is no account and no telemetry.

This guide takes you through everything, one step at a time, with the words the app shows on screen (in **bold**).
At the end, it says what to report and how. Write down anything that surprises you, confuses you or takes long: that
is exactly what we want to know.

## What you need

- **A Windows 11 PC** with virtualization turned on in its firmware (most PCs have it on; the app tells you if it is
  off). An NVIDIA graphics card makes the chat much faster, but is not needed.
- **Free space** on the drive of your user folder. The AI chat and transcription need at least 86 GiB free. Your hub PC
  (below) needs 106 GiB, which also leaves room for your recordings. With less than 86 GiB, the app warns **"The AI
  chat and transcription may not run on this PC"** when you choose what the PC shares. The share it suggests needs
  126 GiB free, or 146 GiB on the hub PC; with less, it suggests a smaller share.
- **Choose your hub PC.** The first PC you install becomes your cloud's **hub PC**: pick the one that is on most
  often. Your phone reaches your cloud only while the hub PC is on, awake and signed in.
- **A phone:** an iPhone with a current iOS (Safari), or an Android phone with a current Chrome.
- **Optional, a second Windows 11 PC** to add to your cloud.
- **Time and data:** about 15 minutes per PC, more if Windows has to install WSL and restart. The first chat and the
  first transcription download AI models of several gigabytes.

## 1. Download the installer

Download the installer (a `.exe` file) from the release page of the beta. If you want to check that the file arrived
intact, the release page lists its SHA-256 checksum. In PowerShell:

```powershell
Get-FileHash "$env:USERPROFILE\Downloads\<the installer>.exe" -Algorithm SHA256
```

The long number it prints must equal the one on the release page.

## 2. Install, past SmartScreen

This beta's installer is not signed yet, so when you open it, **Windows SmartScreen** says **"Windows protected your
PC"**. Click **More info**, check that the app is the installer you downloaded, then click **Run anyway**.

Your antivirus may also warn about the file, because it is new and unsigned. Do not turn your antivirus off: write
down what it said and report it (see [What to report](#what-to-report-and-how)).

The installer installs P2PC for your Windows user only. If P2PC does not open by itself when the installer finishes,
open it from the Start menu. While it runs, its icon is in the notification area next to the clock (you may have to
click the small arrow there to see it).

## 3. The first run

The app goes through these steps. You can stop at any step and come back later.

1. **Welcome.** Five lines say what P2PC does and does not do. Below them, one question: **"Check for updates and
   verify the web app automatically:"** with **Yes** and **No**. **For the beta, please choose "Yes"**: the app then
   checks for updates, and checks the web app your phone uses, when it starts and once a day. Then click **Start**.
2. **Checking this PC.** The app checks Windows, virtualization, WSL (Windows' own Linux environment, where P2PC runs
   its work), the free space and the graphics driver.
   - If WSL is missing or too old, click **Install WSL**. Windows asks once for administrator permission: click
     **Yes**. It may then ask you to restart: "Restart your PC to finish installing WSL. P2PC opens again after the
     restart."
   - If virtualization is off, the app explains how to turn it on in the firmware.
3. **What this PC shares.** How much of this PC your cloud may use: **CPU cores**, **RAM (GiB)**, **Share the GPU**
   (only with a suitable NVIDIA card), and **Disk space for P2PC**. The app marks the 50 GiB that the AI chat and
   transcription need: keep the disk space at or above that mark. **Keep this PC awake while sharing** stops Windows
   from putting the PC to sleep while it shares.
   - **Only use memory this PC is not using** is on: P2PC offers only the memory Windows has free, minus a margin
     for you, and the RAM figure becomes the most it may take (**At most this much RAM (GiB)**). Turn it off to
     offer that figure whatever you are using.
   - **Share on battery** is off: a laptop takes no new work while it runs on its battery, and starts again about a
     minute after you plug it in. A desktop PC with no battery is never paused by it.

   The suggested values are fine: click **Continue**. You can change them later: the memory switch with the share on
   **This PC**, **Share on battery** in **Settings**.
4. **Create or join.** On your first PC, click **Create my cloud**. (On a second PC you click **Join my cloud**
   instead: see [Add a second PC](#6-add-a-second-pc).)
5. **Add my phone.** Pair your phone now: see the next section.
6. **Your cloud is ready.** Done.

**Keep the P2PC app running while this PC shares**: it starts when you sign in, and its icon stays near the clock
(do not choose **Quit**). The app tells P2PC how much memory Windows has free and whether the PC runs on battery, so
that P2PC takes only memory you are not using and starts no new work on battery. Work that already runs is never
stopped for this. While the app is closed, P2PC cannot see either: **This PC** then says "Keep the P2PC app running so
P2PC follows this PC's free memory."

**The Windows firewall.** At some point Windows may show **"Windows Security"** with **"Windows Defender Firewall has
blocked some features of this app"** for P2PC. P2PC works whichever answer you give: it adds no firewall rule, and its
connections go out from your PC or through a relay. Please write down which answer you chose, and whether the network
was your home, your work or a public one.

**The P2PC icon** near the clock shows the state of this PC: **Sharing**, **Paused** or **Stopped**. Its menu has
**Pause** and **Resume**, **Stop sharing this PC…** and **Turn off my cloud…** on the hub PC (**Stop sharing…** on
another PC), **Open P2PC** and **Quit**.

## 4. Pair your phone

In the step **Add my phone**, click **Show the pairing code**. A QR code appears, with "Scan this code with your
phone's camera." It works for 10 minutes; **New code** makes a new one.

**iPhone:**

1. Open the **Camera**, point it at the QR code and tap the link that appears. It opens in Safari.
2. Safari shows **"Add P2PC to your Home Screen first"**: tap the **Share** button, then **Add to Home Screen**, then
   **Add**. (Safari forgets what a website stores after 7 days without use; from the Home Screen, P2PC stays paired.)
3. Open **P2PC** from your Home Screen, tap **Scan pairing code**, allow the camera, and scan the same QR code again.
4. The phone says **"Paired with …"** and the name of your cloud. Tap **Continue**.

**Android:**

1. Point the camera (or Google Lens) at the QR code and open the link in **Chrome**.
2. If the page asks, tap **Scan pairing code**, allow the camera, and scan the code.
3. The phone says **"Paired with …"**. If it offers "Install P2PC to open it like an app.", tap **Install**. Then tap
   **Continue**.

On the PC, your phone now shows as **"Paired: …"**. If a phone appears that is not yours, click **Revoke** next to it.
Each code pairs one phone: to pair another phone, click **Show the pairing code** again. When all your phones are
paired, click **Continue**.

**Pair all your phones now.** In this beta, the app pairs phones only during this step.

## 5. Chat and transcribe from your phone

**Private chat.** Open P2PC on your phone and tap **Chat**. The page is called **Private chat**. Choose a **Model**
(the suggested one is fine) and tap **Start the chat**. You then see **"Waiting for a PC"**, **"Starting the chat
service"** and, the first time on a PC, **"Downloading the model"** with its progress: this can take a while. At
**"Ready"**, type in **Message** and tap **Send**; **Stop** stops an answer. **"Running on CPU: slow"** means that no
graphics card is used. When you are done, tap **Stop the chat service** (it also stops by itself after a while without
use). The conversation is kept only on your phone; **Clear history** deletes it.

**Transcribe.** Tap **Transcribe**, then **Audio file**, choose a recording, and tap **Transcribe**. The file goes to
your hub PC, then a PC of your cloud transcribes it. The first transcription on a PC first downloads its model, and the
page says how much. You can close the page: the work goes on, and the result waits under **Your transcriptions**.
Then tap **Download text**, **Download subtitles (SRT)** or **Download subtitles (VTT)**, or **Share**.

## 6. Add a second PC

You need your paired phone and the hub PC, switched on.

1. On the **second PC**, install P2PC (sections 1 to 3). At **Create or join**, click **Join my cloud**. It shows a QR
   code: "Scan this code with your paired phone, then tap “Add this PC”. The code is valid for 15 minutes."
2. On your **phone**, open P2PC, tap **Add a PC**, then **Scan invite code**, and scan the code. It asks **"Add a PC
   to …?"**: tap **Add this PC**.
3. The second PC shows **"Your hub PC will show these words"** and six words.
4. On the **hub PC**, open the P2PC window and click **Add a PC**. Under **"A new PC wants to join your cloud"** you see
   six words. **Approve only if they are the same words as on the second PC**: then click **Approve**. If they differ,
   click **Reject**.
5. Your phone now shows six words (**"Check the words on the new PC"**), and the second PC shows six words too, with
   "Your phone shows a phrase too: join only if it is the same." If they are the same, click **Join** on the second PC.
6. The second PC says **"This PC has joined your cloud and shares what you chose."** Click **Continue**.

If words ever differ, stop, do not approve or join, and report it.

**Without a phone:** on the hub PC, open **Add a PC**, and under **Invite text** click **Copy invite** (leave
**Pre-approve** unticked). Send the text to the second PC by a private channel: it works once, within 15 minutes. On
the second PC, click **Join my cloud**, paste it in **Paste invite** and click **Join with this invite**, then **Start
sharing**. The second PC shows its six words; on the hub PC, under **New PC waiting**, check that the words are the
same, and click **Approve**.

## 7. Uninstall

Uninstall the other PCs first, and the hub PC last: uninstalling the hub PC deletes your cloud.

1. Open Windows **Settings** → **Apps** → **Installed apps**, find **P2PC**, click **…** and then **Uninstall**.
2. A P2PC window says what it removes: its scheduled task, its WSL distro (with its container images and AI models)
   and its files in your profile.
   - On the hub PC, it says **"This PC hosts your cloud. Uninstalling deletes your cloud: your phone and your other
     PCs will lose it."** Tick **I understand: delete my cloud** to go on.
   - If it lists backups (left by an update that did not finish), leave **Also delete these backups** unticked unless
     you are sure you do not need them.
3. Click **Uninstall** and wait: **"Removing P2PC… This can take a minute."** It ends with **"P2PC was removed from
   this PC."** and says where its log is: `%TEMP%\p2pc-uninstall-<date and time>.log`.

WSL itself stays installed, because it is part of Windows. On your phone, open P2PC's **Settings** and tap **Forget this
cloud**, then remove P2PC from your Home Screen (or uninstall the installed app on Android).

## What to report and how

Report each problem as an issue on the project's GitHub page: open **Issues**, then **New issue**, then **Bug
report**. Under **Component** choose **Other** and write "desktop app" or "phone". Please give:

- **what you did, what you expected, and what happened**, with the exact message (a screenshot helps);
- **when** it happened (date and time), and on which PC or phone;
- **the versions**: on the phone, P2PC's **Settings** → **Versions** (the web app's and the hub's); on a PC, Windows
  **Settings** → **Apps** → **Installed apps** shows P2PC's version; and your Windows and phone versions;
- for an uninstall problem, the log `%TEMP%\p2pc-uninstall-<date and time>.log` (read it first; Windows deletes it
  after a while).

Please also tell us, even when nothing went wrong: what SmartScreen and your antivirus said, your answer to the
firewall question, how long each step took, and where this guide did not match what you saw.

**Never put these in a report, a screenshot or a message**: pairing codes or links, QR codes (cover them in
screenshots), invite texts, keys (`p2pc_sk_…`), join tokens (`p2pc_join_…`), and the names or addresses of your PCs
and networks. Issues are public.

**A security problem** (for example, something that lets another person use your cloud, or a job that reaches your
network) does not go in a public issue: open the repository's **Security** tab, then **Report a vulnerability**. See
[`SECURITY.md`](../SECURITY.md), which also lists the known limits of this beta.

If you run your own relay or your own copy of the web app, [`docs/self-hosting.md`](self-hosting.md) says how.
