# SignalESP32
 
## An unofficial client to send and receive Signal Messenger messages on ESP32
 
The ESP32 links to your Signal account as a secondary device and talks directly to Signal's servers. No phone bridge or companion server is needed (your phone remains the primary device).
 
> **Warning:** this is an experimental project, not affiliated with or endorsed by Signal. It has not been security audited. Do not use it for sensitive conversations.
 
## Features
 
- Device linking with a QR code
- Receive and send one-to-one text messages
- "Note to Self" and copies of sent messages on your other devices
- Contact sync from your phone, with search
- Account keys stored encrypted with a passphrase (PBKDF2 + AES-256-GCM)
 
## Requirements
 
- ESP32-S3 with PSRAM (recommended and tested: **N16R8**, 16 MB flash, 8 MB PSRAM)
- Arduino IDE with the **esp32** board package 3.x
- Libraries: **wolfssl** (by wolfSSL Inc.) and **ArduinoJson** 7
- A 2.4 GHz Wi-Fi network
- A phone with a registered Signal account
 
## How to use
 
### 1. Set up the project
 
Copy all the files into an Arduino sketch folder named `signal_autonome` (same name as the `.ino` file).
 
Install wolfSSL, then **replace** `Arduino/libraries/wolfssl/src/user_settings.h` with the one from this repository. This also affects your other wolfSSL projects, so back up the original.
 
Set your Wi-Fi credentials in `signal_autonome.ino`:
 
```cpp
const char* WIFI_SSID = "TON_SSID";          // your network name
const char* WIFI_PASS = "TON_MOT_DE_PASSE";  // your password
```
 
Do not commit your real credentials.
 
### 2. Flash the board
 
| Arduino IDE setting | Value |
|---|---|
| Board | ESP32S3 Dev Module |
| Flash Size | 16MB |
| PSRAM | OPI PSRAM |
| Partition Scheme | Custom (uses `partitions.csv`) |
| USB CDC On Boot | Disabled on the UART port, Enabled on the native USB port |
 
### 3. Link your account
 
Open the Serial Monitor at **115200 baud**, line ending **Newline**. The firmware messages are in French.
 
1. Choose a passphrase of at least 12 characters and type it twice.
2. A QR code appears. On your phone, go to **Signal > Settings > Linked devices > Link a new device** and scan it.
3. The board appears as `ESP32-S3` in your linked devices.
 
After a reboot, enter the same passphrase to unlock the keys.
 
### 4. Commands
 
| Command | Action |
|---|---|
| `/sync` | Request your contacts from your phone |
| `/contacts` | List the synced contacts |
| `/find <text>` | Search contacts by name or number |
| `/to <name \| number \| uuid>` | Select the recipient |
| `/to moi` | Select "Note to Self" |
| any other text | Send it to the selected recipient |
 
Example:
 
```
/sync
/to Alice
Hello from my ESP32!
```
 
### Reset
 
To remove the account from the board, remove the device in your phone's **Linked devices**, reset the board, then type `EFFACER` at the passphrase prompt.
 
## Limitations
 
- **Sender certificates are not verified:** a malicious sender could impersonate one of your contacts.
- Contact identity keys are not stored, so key changes are not detected.
- Sessions and contacts are kept in RAM and lost on reboot.
- Messages are not acknowledged: they are delivered again at each connection.
- Every sent message opens a new session. Avoid sending in bursts.
- Groups, attachments and calls are not supported.
- Anyone who dumps the flash can try to guess your passphrase offline. Use a strong one.
 
## License
 
AGPL-3.0. wolfSSL and ArduinoJson keep their own licenses.
 
"Signal" is a trademark of its respective owner. Use this unofficial client at your own risk.
