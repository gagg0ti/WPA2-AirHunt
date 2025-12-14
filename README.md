# WPA2 Handshake Capture & Password Cracking Automation System

A comprehensive automated system for WiFi security assessment that performs network discovery, handshake capture, and password cracking. This project consists of two integrated components: a **client system** for capturing WPA2 handshakes and a **server system** for processing and cracking passwords.

## 🎯 Overview

This project provides a fully automated solution for:

1. **Network Discovery**: Automatically scans for WPA2-protected WiFi networks
2. **Handshake Capture**: Captures WPA2 4-way handshakes through automated deauthentication
3. **Password Cracking**: Processes captured handshakes and attempts password recovery using multiple wordlists
4. **Metadata Tracking**: Comprehensive logging of all operations with geolocation data
5. **Secure Transfer**: Automated SFTP-based file transfer between client and server

## System Architecture

The system follows a two-tier architecture:

```
┌─────────────────────────────────────────────────────────┐
│                    CLIENT SYSTEM                        │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌─────────┐ │
│  │ Scanner  │→ │ Capture  │→ │ Deauth   │→ │ Geoloc  │ │
│  └──────────┘  └──────────┘  └──────────┘  └─────────┘ │
│       ↓              ↓             ↓              ↓       │
│  ┌──────────────────────────────────────────────────┐  │
│  │      CSV Logger & SFTP Uploader                   │  │
│  └──────────────────────────────────────────────────┘  │
│                           ↓                               │
│                    [SFTP Upload]                          │
└─────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────┐
│                    SERVER SYSTEM                        │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐   │
│  │File Monitor  │→ │  Validator   │→ │   Cracker    │   │
│  └──────────────┘  └──────────────┘  └──────────────┘   │
│         ↓                  ↓                  ↓            │
│  ┌──────────────────────────────────────────────────┐   │
│  │      CSV Manager & Metadata Tracking              │   │
│  └──────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────┘
```

### Components

**Client System** (`wpa2-client/`):
- Network scanner using airodump-ng
- Handshake capture manager
- Deauthentication controller
- Geolocation provider
- CSV metadata logger
- SFTP file uploader

**Server System** (`wpa2-server/`):
- File monitoring system
- Handshake validator
- Password cracker (hashcat)
- CSV metadata manager


## 🔒 Security & Ethics

### ⚠️ IMPORTANT LEGAL NOTICE

**This system is for authorized security testing ONLY.**

- **Unauthorized access to computer networks is illegal**
- **Only use on networks you own or have explicit written permission to test**
- **Obtain proper authorization before use**
- **Follow all applicable laws and regulations**

### Security Features

- **Whitelist-Based Targeting**: Only processes authorized networks
- **Secure File Transfer**: SFTP with key-based authentication
- **Audit Trail**: Comprehensive logging of all operations
- **Authorization Checks**: Multiple layers of authorization validation

### Ethical Considerations

- Designed for penetration testing and security research
- Intended for controlled lab environments
- Requires explicit authorization
- Respects privacy and legal boundaries

## 🐛 Troubleshooting

### Common Issues

#### Client Issues

**Problem**: "airodump-ng not found"
- **Solution**: Install aircrack-ng: `sudo apt-get install aircrack-ng`

**Problem**: "Permission denied"
- **Solution**: Run with sudo: `sudo python client.py wlan0mon`

**Problem**: "Interface not found"
- **Solution**: Verify interface name and ensure monitor mode is enabled

**Problem**: "No networks found"
- **Solution**: Check whitelist configuration, verify WPA2 networks exist

#### Server Issues

**Problem**: "hashcat not found"
- **Solution**: Install hashcat: `sudo apt-get install hashcat`

**Problem**: "Wordlist not found"
- **Solution**: Verify wordlist paths in server_config.yaml

**Problem**: "No handshakes detected"
- **Solution**: Check uploads directory, verify file completeness

### Debugging

- Check log files in `logs/` directories
- Verify configuration files are correct
- Ensure all dependencies are installed
- Check file permissions

## 📚 Documentation

### Detailed Documentation

- **Client Documentation**: `wpa2-client/README.md`
- **Server Documentation**: `wpa2-server/README.md`
- **Wordlists Guide**: `wpa2-server/wordlists/README.md`

### Configuration Files

- Client: `wpa2-client/client_config.yaml`
- Server: `wpa2-server/server_config.yaml`

### Log Files

- Client logs: `wpa2-client/logs/client.log`
- Server logs: `wpa2-server/logs/server.log`

### Metadata Files

- Client metadata: `wpa2-client/metadata.csv`
- Server metadata: `wpa2-server/metadata.csv`

## 🤝 Contributing

This is an educational/research project. Contributions should:

1. Follow ethical guidelines
2. Include proper documentation
3. Maintain security best practices
4. Include appropriate tests

## 📄 License

This project is for educational and authorized security research purposes only.

**Legal Disclaimer**: The use of this software for unauthorized access to computer networks is strictly prohibited and may be illegal. Users are solely responsible for ensuring they have proper authorization before using this system.

---

**Remember**: Always obtain proper authorization before using this system. Unauthorized access to networks is illegal and unethical.

**Status**: ✅ Production Ready - Fully functional and tested

