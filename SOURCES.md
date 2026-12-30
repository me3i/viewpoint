# Forensic Test Data Sources

Publicly documented, legally shareable forensic training resources verified for Round 7 testing and reference:

| Resource | URL | License / Terms | Notes |
|---|---|---|---|
| **NIST CFReDS** (Computer Forensic Reference Data Sets) | https://www.nist.gov/itl/ssd/software-quality-group/computer-forensics-tool-testing-program-cftt/cfreds | Public domain (U.S. Government work) | Simulated disk images, memory dumps, and mobile evidence sets for forensic tool validation. Not bundled in git due to multi-hundred-MB archive sizes. |
| **Digital Corpora** | https://digitalcorpora.org/ | Freely accessible open data (AWS Open Data); educational/research use | Disk images, memory dumps, PCAPs, and scenario corpora (e.g., M57). Not bundled in git due to size. |
| **MemLabs** (by P. Abhiram Kumar / team bi0s) | https://github.com/stuxnet999/MemLabs | Free for educational use (author requests attribution & link back) | Windows memory forensics CTF dumps with published write-ups. Not bundled in git (multi-GB RAM images). |
| **DIVA (Damn Insecure and Vulnerable App)** | https://github.com/payatu/diva-android | Open-source (intentionally vulnerable Android training app) | Safe, no live malware; used as reference schema/pattern for APK static analysis. |
| **InsecureBankv2** | https://github.com/dineshshetty/InsecureBankv2 | Open-source (intentionally vulnerable Android training app) | Safe, no live malware; used as reference schema/pattern for APK static analysis. |

## Verification Note

Because this repo stays small, offline, and self-contained (and avoids committing multi-GB disk/RAM images or third-party APKs to git), `tests/verify.sh` generates deterministic, spec-compliant synthetic fixtures using independent system tools (`python3` `sqlite3`, `zipfile`, `mkfs.fat`, `openssl`, `ssh-keygen`, `gcc`, `ffmpeg`, `PIL`) with known expected ground-truth values. Any analyzer path requiring multi-GB external images or tools not installed locally is explicitly marked `NOT_TESTED` in `tests/verify.sh` and documented honestly in `docs/CAPABILITIES.md`.
