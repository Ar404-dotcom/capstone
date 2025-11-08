# Image Malware Detection System

A Streamlit-based web application for detecting malware and suspicious content in image files.

## Features

- 🔍 Multi-layered scanning approach
- 🦠 ClamAV virus detection (optional)
- 📊 LSB steganography detection
- 🔐 File structure validation
- 📁 Multiple file upload support
- 🎨 Interactive web interface

## Installation

### Prerequisites

For Windows (without ClamAV):
```powershell
pip install -r requirements.txt
```

For full functionality with ClamAV (Linux/macOS):
```bash
# Install ClamAV
sudo apt-get update
sudo apt-get install -y clamav clamav-daemon

# Install Python dependencies
pip install -r requirements.txt
```

**Note:** ClamAV is not easily available on Windows. The application will still work without it, but virus signature detection will be limited.

## Usage

1. Start the Streamlit application:
```powershell
streamlit run app.py
```

2. Open your browser to `http://localhost:8501`

3. Upload image files (JPG, PNG, GIF, BMP, TIFF)

4. Click "Scan Images" to analyze

5. Review the results for each file

## Detection Methods

### Virus Scanning
- Uses ClamAV to detect known malware signatures

### Steganography Detection
- Chi-square test on LSB (Least Significant Bit)
- Detects hidden data in image pixels

### Structure Analysis
- JPEG EOI marker validation
- PNG chunk integrity checking
- Image file format verification

### Appended Data Detection
- Checks for hidden ZIP, RAR, 7z, or CAB archives

## Results Interpretation

- **✅ SAFE**: No threats or anomalies detected
- **⚠️ SUSPICIOUS**: Potential issues found (steganography, structural anomalies)
- **❌ MALICIOUS**: Malware detected by antivirus scanner

## Files

- `app.py` - Main Streamlit application
- `requirements.txt` - Python dependencies
- `malware.ipynb` - Original Jupyter notebook

## Troubleshooting

### "ClamAV scan issue" on Windows
This is normal on Windows. The app will still scan using other detection methods.

### "libmagic" errors on Windows
Install `python-magic-bin` instead of `python-magic`:
```powershell
pip install python-magic-bin
```

### Permission errors
Run the terminal as Administrator if you encounter permission issues.

## License

For educational purposes only.
