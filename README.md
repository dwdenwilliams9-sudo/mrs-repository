# MRS Repository

Installable app for **Mines Rescue Services South Africa** holding the MRS document repository:

- **Course Manuals**
- **MRS Code**
- **QM Forms**
- **Agreements**
- **Data Input** – add or remove documents (needs a GitHub access key entered once per device)

Live at `https://dwdenwilliams9-sudo.github.io/mrs-repository/` (GitHub Pages, branch `main`, root).
Open it on a phone or PC and choose *Install app* / *Add to Home screen* – it opens full-screen with the MRS badge.

Everything is encrypted (AES-256-GCM): documents are stored as `files/<section>/<id>.bin` and listed in `library.enc.json`. `keys.json` holds no access codes – only the repository key locked under each person's code (PBKDF2, 400,000 rounds). Access codes are managed by the administrator on the Data Input tab.
