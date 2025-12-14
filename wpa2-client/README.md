# WPA2 Handshake Capture Client

Single script for scanning, deauthentication, capture, geolocation, and SFTP upload.

## Features

- **Scanning**: Continuously scans for WPA2 networks
- **Filtering**: Filters by whitelisted SSIDs from config
- **Deauthentication**: Deauths clients on whitelisted networks
- **Capture**: Captures 4-way handshake
- **Validation**: Validates handshake immediately (hcxpcapngtool)
- **Geolocation**: Gets location (Android/Nethunter GPS, GPSD, or IP-based)
- **Metadata Logging**: Logs to CSV with all details
- **SFTP Upload**: Uploads files to server automatically (background thread)

## Prerequisites

1. **Linux** (for aircrack-ng tools)
2. **Python 3.7+**
3. **Root/sudo access** (for packet capture)
4. **Required tools**:
   - `aircrack-ng` suite (airodump-ng, aireplay-ng)
   - `hcxpcapngtool` (for handshake validation, part of hcxtools)

## Installation

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Install aircrack-ng and hcxtools:
```bash
# Ubuntu/Debian
sudo apt-get install aircrack-ng hcxtools

# OR install hcxtools from source:
# git clone https://github.com/ZerBea/hcxtools.git
# cd hcxtools
# make
# sudo make install
```

3. Configure `client_config.yaml`:
   - Set whitelisted SSIDs
   - Configure SFTP settings
   - Set geolocation preferences

## Usage

1. Put wireless interface in monitor mode:
```bash
sudo airmon-ng start wlan0
# Note the new interface name (usually wlan0mon)
```

2. Run client:
```bash
python client.py wlan0mon
```

3. With custom config:
```bash
python client.py wlan0mon --config custom_config.yaml
```

## Configuration

Edit `client_config.yaml` to configure:
- Whitelisted SSIDs
- Scanning parameters
- Deauthentication settings
- Capture settings
- Geolocation preferences
- SFTP upload settings

## Output

All data is saved in the current directory:
- `./captures/` - Capture files (.cap)
- `./metadata.csv` - Metadata log
- `./logs/client.log` - Log file

## Geolocation

The client automatically detects the device type and uses the best available geolocation method:
- **Android/Nethunter**: Uses termux-location for GPS/network location
- **Linux**: Uses GPSD if available, falls back to IP geolocation
- **Fallback**: IP-based geolocation if GPS unavailable

If geolocation fails, the client continues operation and logs a warning message.

## Notes

- Requires root/sudo privileges for packet capture
- Only targets whitelisted SSIDs
- Designed for authorized security research only
- All data saved in current directory



