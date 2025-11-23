# WPA2 Handshake Processing Server

Single script for monitoring incoming handshake files, cracking passwords, and CSV synchronization.

## Features

- **File Monitoring**: Monitors uploads directory for new handshake files
- **Validation**: Validates incoming handshake files
- **Password Cracking**: Cracks passwords using wordlists (hashcat or aircrack-ng)
- **CSV Synchronization**: Syncs metadata CSV with client
- **Automatic Processing**: Processes files automatically in background

## Prerequisites

1. **Linux** (for hashcat/aircrack-ng)
2. **Python 3.7+**
3. **Required tools**:
   - `hashcat` (recommended) or `aircrack-ng`
   - `cap2hccapx` (for handshake validation and conversion)

## Installation

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Install hashcat (recommended):
```bash
# Ubuntu/Debian
sudo apt-get install hashcat

# Install cap2hccapx (usually comes with hashcat-utils)
# Or download from: https://github.com/hashcat/hashcat-utils
```

3. Add wordlists to `./wordlists/` directory:
   - rockyou.txt
   - common_passwords.txt
   - custom_wordlist.txt
   - (Add your own wordlists)

4. Configure `server_config.yaml`:
   - Set wordlist paths
   - Configure cracking parameters
   - Set SFTP settings for CSV sync

## Usage

1. Run server:
```bash
python server.py
```

2. With custom config:
```bash
python server.py --config custom_server_config.yaml
```

3. Run in background:
```bash
nohup python server.py > server.log 2>&1 &
```

## Configuration

Edit `server_config.yaml` to configure:
- File monitoring settings
- Password cracking settings (tool, wordlists, parameters)
- CSV synchronization settings
- SFTP settings (if using SFTP sync)

## Output

All data is saved in the current directory:
- `./uploads/` - Incoming handshake files
- `./processed/` - Processed files (after cracking)
- `./cracked/` - Cracked passwords
- `./backups/` - CSV backups
- `./metadata.csv` - Metadata log (synced with client)
- `./logs/server.log` - Log file

## Password Cracking

The server tries wordlists in priority order:
1. First wordlist (e.g., rockyou.txt)
2. Second wordlist (e.g., common_passwords.txt)
3. Third wordlist (e.g., custom_wordlist.txt)
4. (Continues until password found or all wordlists tried)

## CSV Synchronization

The server syncs metadata CSV with the client:
- Downloads client CSV via SFTP (if enabled)
- Merges changes (server fields take precedence)
- Uploads updated CSV back to client
- Backs up CSV before sync

## Notes

- Requires hashcat or aircrack-ng for password cracking
- Wordlists should be in `./wordlists/` directory
- All data saved in current directory
- Designed for authorized security research only



