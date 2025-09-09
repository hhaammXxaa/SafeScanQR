import os
import cv2
import numpy as np
from PIL import Image
import requests
import json
import socket

# Try to import pyzbar for fallback QR detection
try:
    from pyzbar.pyzbar import decode
    PYZBAR_AVAILABLE = True
except (ImportError, FileNotFoundError, OSError):
    PYZBAR_AVAILABLE = False

# Built-in API keys for this app
GOOGLE_SAFE_BROWSING_API_KEY = "AIzaSyAOXSYn1SN-4ULBFWj-3VJok8tEHO_Cyk8"
ABUSEIPDB_API_KEY = "d0fa5ae48174142aacf4062812ddc939d6b4f03f440b81fb1d4b07b9423cff8a777c8fed4275cd68"

# Security analysis settings
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "reset", "secure", "account", "banking",
    "goog1e", "micros0ft", "paypa1", "free", "giveaway", "gift", "update",
    "win", "claim", "limited", "urgent", "password", "confirm", "bank",
    "credit", "card", "ssn", "social", "security", "paypal", "amazon"
]

SUSPICIOUS_DOMAINS = [
    ".xyz", ".top", ".ru", ".tk", ".ml", ".ga", ".cf", ".cc", ".cn",
    "bit.ly", "tinyurl", "shorturl", "rb.gy", "goo.gl", "t.co", "is.gd",
    "v.gd", "ow.ly", "su.pr", "twurl.nl", "snipurl.com", "short.to"
]

class SecurityAnalyzer:
    """Backend class for QR code detection and security analysis"""
    
    @staticmethod
    def decode_qr_code(image):
        """Decode QR codes from an image using multiple methods"""
        try:
            # Convert PIL image to OpenCV format with proper channel handling
            if isinstance(image, Image.Image):
                # Handle different image modes
                if image.mode in ['RGBA', 'LA', 'P']:
                    # Convert RGBA, LA (grayscale with alpha), or palette to RGB
                    image = image.convert('RGB')
                elif image.mode not in ['RGB', 'L']:
                    # Convert any other mode to RGB
                    image = image.convert('RGB')
                
                # Convert to numpy array
                img_array = np.array(image)
                
                # Handle different array shapes
                if len(img_array.shape) == 3:
                    if img_array.shape[2] == 3:  # RGB
                        img_cv = cv2.cvtColor(img_array, cv2.COLOR_RGB2BGR)
                    elif img_array.shape[2] == 4:  # RGBA
                        # Convert RGBA to RGB first, then to BGR
                        rgb_array = cv2.cvtColor(img_array, cv2.COLOR_RGBA2RGB)
                        img_cv = cv2.cvtColor(rgb_array, cv2.COLOR_RGB2BGR)
                    else:
                        return [], "error", f"Unsupported image format with {img_array.shape[2]} channels"
                elif len(img_array.shape) == 2:  # Grayscale
                    img_cv = img_array
                else:
                    return [], "error", f"Invalid image format: unexpected shape {img_array.shape}"
            else:
                img_cv = image
                
            # Ensure the image has the right number of channels for grayscale conversion
            if len(img_cv.shape) == 3:
                # Convert to grayscale
                gray = cv2.cvtColor(img_cv, cv2.COLOR_BGR2GRAY)
            elif len(img_cv.shape) == 2:
                # Already grayscale
                gray = img_cv
            else:
                return [], "error", "Invalid image format: unexpected number of dimensions"
            
            # Method 1: Try OpenCV QRCodeDetector
            qr_detector = cv2.QRCodeDetector()
            data, bbox, straight_qrcode = qr_detector.detectAndDecode(gray)
            
            urls = []
            if data and data.strip():
                urls.append(data.strip())
                return urls, "success", f"QR Code detected: {data.strip()}"
            
            # Method 2: Try with different preprocessing
            # Apply Gaussian blur to reduce noise
            blurred = cv2.GaussianBlur(gray, (5, 5), 0)
            data, bbox, straight_qrcode = qr_detector.detectAndDecode(blurred)
            
            if data and data.strip():
                urls.append(data.strip())
                return urls, "success", f"QR Code detected (preprocessed): {data.strip()}"
            
            # Method 3: Try with adaptive threshold
            adaptive_thresh = cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 11, 2)
            data, bbox, straight_qrcode = qr_detector.detectAndDecode(adaptive_thresh)
            
            if data and data.strip():
                urls.append(data.strip())
                return urls, "success", f"QR Code detected (adaptive threshold): {data.strip()}"
            
            # Method 4: Try with different threshold values
            for thresh_val in [127, 100, 150, 75, 180]:
                _, binary = cv2.threshold(gray, thresh_val, 255, cv2.THRESH_BINARY)
                data, bbox, straight_qrcode = qr_detector.detectAndDecode(binary)
                
                if data and data.strip():
                    urls.append(data.strip())
                    return urls, "success", f"QR Code detected (threshold {thresh_val}): {data.strip()}"
            
            # Method 5: Try with morphological operations
            kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (3, 3))
            morph = cv2.morphologyEx(gray, cv2.MORPH_CLOSE, kernel)
            data, bbox, straight_qrcode = qr_detector.detectAndDecode(morph)
            
            if data and data.strip():
                urls.append(data.strip())
                return urls, "success", f"QR Code detected (morphological): {data.strip()}"
            
            # Method 6: Try with edge enhancement
            edges = cv2.Canny(gray, 50, 150)
            data, bbox, straight_qrcode = qr_detector.detectAndDecode(edges)
            
            if data and data.strip():
                urls.append(data.strip())
                return urls, "success", f"QR Code detected (edge enhanced): {data.strip()}"
            
            # Method 7: Fallback to pyzbar if available
            if PYZBAR_AVAILABLE:
                try:
                    # Convert back to PIL image for pyzbar
                    pil_image = Image.fromarray(gray)
                    decoded_objects = decode(pil_image)
                    
                    for obj in decoded_objects:
                        if obj.data:
                            data_str = obj.data.decode('utf-8')
                            if data_str.strip():
                                urls.append(data_str.strip())
                                return urls, "success", f"QR Code detected (pyzbar): {data_str.strip()}"
                except Exception as pyzbar_error:
                    print(f"Debug: pyzbar fallback failed: {str(pyzbar_error)}")
            
            # If no QR code found
            return [], "warning", "No QR codes found in the image"
            
        except Exception as e:
            return [], "error", f"Error decoding QR code: {str(e)}"

    @staticmethod
    def check_google_safe_browsing(url):
        """Check URL safety using Google Safe Browsing API"""
        try:
            data = {
                "client": {
                    "clientId": "qr-security-scanner",
                    "clientVersion": "1.0"
                },
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}]
                }
            }

            api_key = GOOGLE_SAFE_BROWSING_API_KEY or os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
            if not api_key:
                return None, "Google Safe Browsing API key not configured"

            response = requests.post(
                f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}",
                data=json.dumps(data),
                timeout=10
            )

            if response.status_code == 200:
                result = response.json()
                if "matches" in result:
                    return False, "Unsafe - Detected by Google Safe Browsing"
                else:
                    return True, "Safe - Not flagged by Google Safe Browsing"
            else:
                return None, f"API Error: {response.status_code}"
        except Exception as e:
            return None, f"Error checking Google Safe Browsing: {str(e)}"

    @staticmethod
    def get_ip_from_url(url):
        """Extract IP address from URL"""
        try:
            domain = url.split("//")[-1].split("/")[0]
            ip = socket.gethostbyname(domain)
            return ip
        except socket.gaierror:
            return None
        except Exception as e:
            return None

    @staticmethod
    def check_ip_with_abuseipdb(ip):
        """Check IP reputation using AbuseIPDB"""
        try:
            api_key = ABUSEIPDB_API_KEY or os.getenv("ABUSEIPDB_API_KEY", "")
            if not api_key:
                return None

            url = "https://api.abuseipdb.com/api/v2/check"
            params = {
                'ipAddress': ip,
                'maxAgeInDays': '90'
            }
            headers = {
                'Key': api_key,
                'Accept': 'application/json'
            }

            response = requests.get(url, headers=headers, params=params, timeout=10)
            result = response.json()

            if 'data' in result:
                data = result['data']
                return {
                    'ip': data['ipAddress'],
                    'abuse_score': data['abuseConfidenceScore'],
                    'country': data['countryCode'],
                    'last_reported': data['lastReportedAt'],
                    'total_reports': data['totalReports']
                }
            else:
                return None
        except Exception as e:
            return None

    @staticmethod
    def rule_based_check(url):
        """Apply rule-based heuristics to detect potentially malicious URLs"""
        url_lower = url.lower()
        
        score = 0
        reasons = []

        # Check for suspicious keywords
        for keyword in SUSPICIOUS_KEYWORDS:
            if keyword in url_lower:
                reasons.append(f"Keyword found: '{keyword}'")
                score += 1

        # Check for suspicious domain extensions or shorteners
        for domain in SUSPICIOUS_DOMAINS:
            if domain in url_lower:
                reasons.append(f"Suspicious domain/shortener: '{domain}'")
                score += 1

        # Additional heuristics
        if url_lower.count('-') > 2:
            reasons.append("Too many hyphens")
            score += 1
        if url_lower.count('.') > 5:
            reasons.append("Too many subdomains or dots")
            score += 1

        verdict = "Malicious" if score >= 2 else "Suspicious" if score >= 1 else "Clean"
        
        return {
            "score": score,
            "reasons": reasons,
            "verdict": verdict
        }

    @staticmethod
    def analyze_url(url):
        """Complete security analysis for a single URL"""
        results = {
            'url': url,
            'google_safe_browsing': {},
            'ip_reputation': {},
            'rule_based': {}
        }
        
        # Google Safe Browsing
        is_safe, message = SecurityAnalyzer.check_google_safe_browsing(url)
        results['google_safe_browsing'] = {
            'is_safe': is_safe,
            'message': message
        }
        
        # IP Reputation
        ip = SecurityAnalyzer.get_ip_from_url(url)
        if ip:
            ip_data = SecurityAnalyzer.check_ip_with_abuseipdb(ip)
            results['ip_reputation'] = {
                'ip': ip,
                'data': ip_data
            }
        else:
            results['ip_reputation'] = {
                'ip': None,
                'data': None
            }
        
        # Rule-based Analysis
        rule_result = SecurityAnalyzer.rule_based_check(url)
        results['rule_based'] = rule_result
        
        return results

    @staticmethod
    def analyze_urls(urls):
        """Analyze multiple URLs for security threats"""
        all_results = []
        for url in urls:
            result = SecurityAnalyzer.analyze_url(url)
            all_results.append(result)
        return all_results 