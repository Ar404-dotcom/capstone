import streamlit as st
import os
import io
import struct
import math
import hashlib
import subprocess
import numpy as np
from PIL import Image
import magic
import imghdr
import tempfile
from scipy.stats import chi2

# Page configuration
st.set_page_config(
    page_title="Image Malware Scanner",
    page_icon="🔍",
    layout="wide"
)

# Title and description
st.title("🔍 Image Malware Detection System")
st.markdown("""
Upload image files to scan for potential malware, steganography, and suspicious content.
The system checks for:
- Virus signatures (ClamAV)
- Appended executable files
- Steganography indicators
- Structural anomalies
""")

# Check ClamAV status
clamscan_path = r"C:\ClamAV\clamav-1.5.1.win.x64\clamscan.exe"
if os.path.exists(clamscan_path):
    try:
        result = subprocess.run([clamscan_path, "--version"], capture_output=True, text=True, timeout=5)
        version_info = result.stdout.strip()
        st.success(f"✅ ClamAV Active: {version_info}")
    except:
        st.warning("⚠️ ClamAV found but not responding")
else:
    st.warning("⚠️ ClamAV not available - virus scanning disabled")

def sha256_of(b):
    return hashlib.sha256(b).hexdigest()

def run_clamav_scan(path):
    """Run ClamAV scan on the file"""
    # ClamAV executable path for Windows
    clamscan_path = r"C:\ClamAV\clamav-1.5.1.win.x64\clamscan.exe"
    
    # Check if ClamAV is available
    if not os.path.exists(clamscan_path):
        return "NOT_AVAILABLE"
    
    try:
        # Run ClamAV scan
        result = subprocess.run(
            [clamscan_path, "--no-summary", path],
            capture_output=True,
            text=True,
            timeout=30
        )
        
        output = result.stdout + result.stderr
        
        if "FOUND" in output:
            # Extract the virus name if possible
            for line in output.split('\n'):
                if "FOUND" in line:
                    return f"INFECTED: {line.split(':')[0].strip()}"
            return "INFECTED"
        elif "OK" in output:
            return "CLEAN"
        else:
            return "UNKNOWN"
            
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    except Exception as e:
        return f"ERROR: {str(e)}"

def detect_mime(path, data):
    ext = os.path.splitext(path)[1].lower()
    mime = magic.from_buffer(data, mime=True)
    typ = imghdr.what(None, data)
    return ext, mime, typ

def jpeg_marker_walk(data):
    info = {'junk_after_eoi': False}
    soi = data.find(b'\xFF\xD8')
    eoi = data.find(b'\xFF\xD9')
    if soi != -1 and eoi != -1 and eoi + 2 < len(data):
        info['junk_after_eoi'] = True
    return info

def parse_png_chunks(data):
    if not data.startswith(b'\x89PNG\r\n\x1a\n'):
        return None
    pos = 8
    chunks = []
    while pos + 8 <= len(data):
        ln = struct.unpack(">I", data[pos:pos+4])[0]
        typ = data[pos+4:pos+8]
        chunks.append(typ)
        if typ == b"IEND":
            break
        pos += 12 + ln
    return chunks

def calculate_chi_square(channel_array):
    """
    Calculates the Chi-square statistic for a single color channel.
    
    Returns the *left-tail p-value*. A very low p-value (e.g., < 0.05) 
    indicates the data fits the "perfectly even" steganography model,
    so we reject the null hypothesis (that the image is clean).
    """
    
    # 1. Get observed frequencies for all 256 pixel values
    # Use int64 to prevent overflow on large images
    observed_freq, _ = np.histogram(channel_array.ravel(), bins=np.arange(257))
    observed_freq = observed_freq.astype(np.int64)

    # 2. Reshape into 128 pairs (0,1), (2,3), ...
    paired_observed = observed_freq.reshape(128, 2)

    # 3. Calculate sum for each pair
    pair_sums = paired_observed.sum(axis=1)

    # 4. Filter out any pairs that never appeared (sum=0)
    non_zero_indices = np.where(pair_sums > 0)[0]
    
    # If no data, or channel is monochrome, it's "clean"
    if len(non_zero_indices) == 0:
        return 1.0  # Return a "clean" p-value (100%)

    paired_observed_nz = paired_observed[non_zero_indices]
    pair_sums_nz = pair_sums[non_zero_indices]

    # 5. Calculate expected frequencies (based on stego hypothesis)
    # Expected = (sum of pair) / 2 for both elements
    expected_freq_nz = np.tile(pair_sums_nz / 2.0, (2, 1)).T

    # 6. Calculate the Chi-square statistic: Σ ( (O - E)² / E )
    # Use .ravel() to flatten for element-wise calculation
    obs_flat = paired_observed_nz.ravel()
    exp_flat = expected_freq_nz.ravel()
    
    # Ensure no division by zero where E=0 (though our filter should prevent this)
    # This calculation is the core of the test
    chi_statistic = np.sum(
        np.divide(
            (obs_flat - exp_flat)**2,
            exp_flat,
            out=np.zeros_like(obs_flat, dtype=np.float64),
            where=exp_flat != 0
        )
    )

    # 7. Calculate the p-value
    # Degrees of freedom = (bins - 1 - estimated_params) = 256 - 1 - 128 = 127
    degrees_of_freedom = 127
    
    # We are doing a left-tailed test.
    # We want P(X <= chi_statistic), which is what .cdf() gives us.
    p_value = chi2.cdf(chi_statistic, df=degrees_of_freedom)
    
    return p_value

def find_appended(data):
    sigs = [b'PK\x03\x04', b'Rar!', b'7z\xBC\xAF\x27\x1C', b'MSCF']
    for s in sigs:
        i = data.find(s)
        if i != -1:
            return s
    return None

def analyze_image(file_path, data):
    verdict = "SAFE"
    reasons = []
    
    # Detect file type
    ext, mime, typ = detect_mime(file_path, data)
    
    # Verify image integrity
    valid = True
    try:
        img = Image.open(io.BytesIO(data))
        img.verify()
    except Exception as e:
        valid = False
        reasons.append(f"Image verification failed: {str(e)}")
        verdict = "SUSPICIOUS"
    
    # ClamAV scan
    clam = run_clamav_scan(file_path)
    if "INFECTED" in clam:
        verdict = "MALICIOUS"
        reasons.append(f"Virus detected: {clam}")
    elif clam == "CLEAN":
        pass  # No issue
    elif clam == "NOT_AVAILABLE":
        reasons.append("ClamAV not available - virus scan skipped")
    elif "ERROR" in clam or "TIMEOUT" in clam:
        reasons.append(f"ClamAV scan issue: {clam}")
    
    # Check for appended data
    app = find_appended(data)
    if app:
        reasons.append(f"Appended archive/executable found: {app}")
        verdict = "SUSPICIOUS"
    
    # JPEG-specific checks (only for JPEG images)
    if mime == 'image/jpeg' or ext in ['.jpg', '.jpeg']:
        jinfo = jpeg_marker_walk(data)
        if jinfo.get("junk_after_eoi"):
            reasons.append("Extra data after EOI (JPEG end marker)")
            verdict = "SUSPICIOUS"
    
    # PNG-specific checks (only for PNG images)
    if mime == 'image/png' or ext == '.png':
        png_chunks = parse_png_chunks(data)
        if png_chunks and b"IEND" not in png_chunks:
            reasons.append("Incomplete PNG structure")
            verdict = "SUSPICIOUS"
    
    # LSB steganography detection
    # Set a significance level (e.g., 5% or 1%).
    # This is the p-value threshold for flagging as "suspicious".
    SIGNIFICANCE_LEVEL = 0.05
    
    try:
        arr = np.array(Image.open(io.BytesIO(data)))
        
        # Handle 2D (Grayscale) vs 3D (Color) images
        if arr.ndim == 2:
            # Grayscale, add a dummy channel axis to loop consistently
            arr = np.expand_dims(arr, axis=2)
        
        num_channels = arr.shape[2]
        
        # Test each channel (e.g., R, G, B). Ignore Alpha (channel 3)
        # as it's often used for transparency, not image data.
        channels_to_test = min(3, num_channels)
        
        for i in range(channels_to_test):
            channel_arr = arr[:, :, i]
            
            # Calculate the p-value for this channel
            p_value = calculate_chi_square(channel_arr)
            
            # A *low* p-value means the data fits the stego model.
            # We reject the "clean" hypothesis.
            if p_value < SIGNIFICANCE_LEVEL:
                channel_names = ['Red', 'Green', 'Blue', 'Gray']
                channel_name = channel_names[i] if i < len(channel_names) else f'Channel {i}'
                reasons.append(f"Possible LSB steganography in {channel_name} channel (p-value={p_value:.4f})")
                if verdict == "SAFE":
                    verdict = "SUSPICIOUS"
                
                # Once we find it in one channel, we can stop.
                break
    
    except Exception as e:
        # Log the error for debugging
        st.warning(f"Chi-square analysis failed: {str(e)}")
        pass
    
    # File hash
    file_hash = sha256_of(data)
    
    return {
        'verdict': verdict,
        'reasons': reasons,
        'mime': mime,
        'ext': ext,
        'type': typ,
        'valid': valid,
        'clamav': clam,
        'hash': file_hash,
        'size': len(data)
    }

# Sidebar for instructions
with st.sidebar:
    st.header("📋 Instructions")
    st.markdown("""
    1. Upload one or more image files
    2. Click 'Scan Images' to analyze
    3. Review the results below
    
    **Verdict Types:**
    - ✅ **SAFE**: No threats detected
    - ⚠️ **SUSPICIOUS**: Anomalies found
    - ❌ **MALICIOUS**: Malware detected
    """)
    
    st.header("ℹ️ System Info")
    st.info("""
    This scanner uses:
    - ClamAV for virus detection
    - PIL for image validation
    - Statistical analysis for steganography
    - File structure validation
    """)

# Main content area
uploaded_files = st.file_uploader(
    "Upload Image Files",
    type=['jpg', 'jpeg', 'png', 'gif', 'bmp', 'tiff'],
    accept_multiple_files=True
)

if uploaded_files:
    st.write(f"📁 **{len(uploaded_files)} file(s) uploaded**")
    
    if st.button("🔍 Scan Images", type="primary"):
        progress_bar = st.progress(0)
        
        for idx, uploaded_file in enumerate(uploaded_files):
            # Update progress
            progress_bar.progress((idx + 1) / len(uploaded_files))
            
            # Create a temporary file
            with tempfile.NamedTemporaryFile(delete=False, suffix=uploaded_file.name) as tmp_file:
                tmp_file.write(uploaded_file.getvalue())
                tmp_path = tmp_file.name
            
            try:
                # Analyze the file
                data = uploaded_file.getvalue()
                result = analyze_image(tmp_path, data)
                
                # Display results
                st.markdown("---")
                col1, col2 = st.columns([2, 1])
                
                with col1:
                    st.subheader(f"📄 {uploaded_file.name}")
                    
                    # Verdict badge
                    if result['verdict'] == "SAFE":
                        st.success("✅ SAFE")
                    elif result['verdict'] == "SUSPICIOUS":
                        st.warning("⚠️ SUSPICIOUS")
                    else:
                        st.error("❌ MALICIOUS")
                    
                    # File info
                    st.write(f"**Type:** {result['mime']} ({result['ext']})")
                    st.write(f"**Size:** {result['size']:,} bytes")
                    st.write(f"**SHA-256:** `{result['hash'][:32]}...`")
                    st.write(f"**Image Valid:** {'Yes' if result['valid'] else 'No'}")
                    st.write(f"**ClamAV Status:** {result['clamav']}")
                    
                    # Findings
                    if result['reasons']:
                        st.write("**🔎 Findings:**")
                        for reason in result['reasons']:
                            st.write(f"- {reason}")
                    else:
                        st.write("**🔎 Findings:** No suspicious patterns detected")
                
                with col2:
                    # Display image thumbnail
                    try:
                        img = Image.open(io.BytesIO(data))
                        st.image(img, caption="Preview", use_container_width=True)
                    except:
                        st.write("Cannot display preview")
                
            finally:
                # Clean up temporary file
                try:
                    os.unlink(tmp_path)
                except:
                    pass
        
        st.success("✅ Scan completed!")
        progress_bar.empty()

else:
    st.info("👆 Upload image files to begin scanning")

# Footer
st.markdown("---")
st.markdown("""
<div style='text-align: center; color: gray;'>
    <small>Image Malware Detection System | Built with Streamlit</small>
</div>
""", unsafe_allow_html=True)
