import re
import json
from datetime import datetime, timedelta
from django.db.models import Q
from django.utils import timezone
from assets.models import AssetReport
from core.models import BlockedIP, BlockedDomain, BlockedAttempt


class PhishingDetectionService:
    """Service for detecting phishing attempts and suspicious activity in asset reports"""
    
    # Suspicious patterns for detection
    SUSPICIOUS_URLS = [
        r'https?://bit\.ly/\w+',
        r'https?://tinyurl\.com/\w+',
        r'https?://[a-z0-9]+\.(tk|ml|ga|cf|ml|gq)',
        r'https?://[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}',
        r'https?://[^/]*\.ru/',
        r'https?://[^/]*\.cn/',
    ]
    
    SUSPICIOUS_KEYWORDS = [
        'click here', 'verify account', 'suspend', 'urgent', 'immediate action',
        'security breach', 'compromised', 'hack', 'malware', 'virus', 'trojan',
        'free download', 'crack', 'keygen', 'patch', 'illegal', 'pirated',
        'bitcoin', 'cryptocurrency', 'wallet', 'investment', 'profit', 'bonus'
    ]
    
    SUSPICIOUS_EMAIL_PATTERNS = [
        r'[a-z0-9]+@[a-z0-9]+\.(tk|ml|ga|cf|gq)',
        r'[a-z0-9]+@tempmail\.',
        r'[a-z0-9]+@10minutemail\.',
        r'[a-z0-9]+@guerrillamail\.',
    ]
    
    def __init__(self):
        self.risk_factors = []
        self.risk_score = 0
    
    def analyze_report(self, report, client_ip=None, user_agent=None):
        """
        Main analysis method for asset reports
        Returns: (risk_score, risk_factors, phishing_flag)
        """
        self.risk_factors = []
        self.risk_score = 0
        
        # Analyze content patterns
        self._analyze_content_patterns(report)
        
        # Validate asset data
        self._validate_asset_data(report)
        
        # Check user behavior
        self._assess_user_behavior(report)
        
        # Check security infrastructure
        if client_ip:
            self._check_security_infrastructure(report, client_ip, user_agent)
        
        # Calculate final risk score
        phishing_flag = self.risk_score >= 70
        
        return self.risk_score, self.risk_factors, phishing_flag
    
    def _analyze_content_patterns(self, report):
        """Analyze text content for suspicious patterns"""
        text_fields = [
            report.unit_name,
            report.os,
            report.pnp_certified_is,
            report.antivirus,
            report.office_productivity,
            report.other_is,
            report.processor_series,
            report.graphics_adapter,
            report.serial_number,
            report.issued_to,
            report.admin_remarks
        ]
        
        combined_text = ' '.join(filter(None, text_fields)).lower()
        
        # Check for suspicious URLs
        for pattern in self.SUSPICIOUS_URLS:
            if re.search(pattern, combined_text, re.IGNORECASE):
                self.risk_score += 25
                self.risk_factors.append(f"Suspicious URL pattern detected: {pattern}")
        
        # Check for suspicious keywords
        for keyword in self.SUSPICIOUS_KEYWORDS:
            if keyword in combined_text:
                self.risk_score += 15
                self.risk_factors.append(f"Suspicious keyword found: {keyword}")
        
        # Check for suspicious email patterns
        for pattern in self.SUSPICIOUS_EMAIL_PATTERNS:
            if re.search(pattern, combined_text):
                self.risk_score += 20
                self.risk_factors.append(f"Suspicious email pattern detected: {pattern}")
    
    def _validate_asset_data(self, report):
        """Validate asset data for inconsistencies"""
        # Check for impossible hardware combinations
        if report.processor_series and report.processor_speed:
            # Very old processor with very new speed is suspicious
            if ('pentium' in report.processor_series.lower() or 
                'celeron' in report.processor_series.lower()) and \
               'ghz' in report.processor_speed.lower() and \
               any(speed in report.processor_speed.lower() for speed in ['3.0', '4.0', '5.0']):
                self.risk_score += 20
                self.risk_factors.append("Inconsistent processor specifications")
        
        # Check for unrealistic memory capacities
        if report.memory_capacity:
            try:
                capacity_gb = float(re.findall(r'\d+\.?\d*', report.memory_capacity)[0])
                if capacity_gb > 128:  # More than 128GB is unusual for standard systems
                    self.risk_score += 15
                    self.risk_factors.append("Unrealistic memory capacity")
            except:
                self.risk_score += 10
                self.risk_factors.append("Invalid memory format")
        
        # Check serial number format
        if report.serial_number:
            # Too short or too long serial numbers
            if len(report.serial_number) < 5 or len(report.serial_number) > 50:
                self.risk_score += 10
                self.risk_factors.append("Suspicious serial number format")
            
            # Common fake patterns
            if report.serial_number.lower() in ['test', 'demo', 'sample', 'n/a', 'xxxxx']:
                self.risk_score += 25
                self.risk_factors.append("Placeholder serial number detected")
    
    def _assess_user_behavior(self, report):
        """Assess user submission behavior"""
        user = report.submitted_by
        
        # Check for rapid successive submissions
        recent_reports = AssetReport.objects.filter(
            submitted_by=user,
            created_at__gte=timezone.now() - timedelta(hours=1)
        ).count()
        
        if recent_reports > 5:
            self.risk_score += 30
            self.risk_factors.append(f"Rapid submission: {recent_reports} reports in last hour")
        
        # Check for submissions at unusual hours (2 AM - 5 AM)
        submission_hour = report.created_at.hour
        if 2 <= submission_hour <= 5:
            self.risk_score += 15
            self.risk_factors.append(f"Unusual submission time: {submission_hour}:00")
        
        # Check user account age
        account_age = timezone.now() - user.date_joined
        if account_age.days < 7:
            self.risk_score += 20
            self.risk_factors.append("Very new user account")
    
    def _check_security_infrastructure(self, report, client_ip, user_agent):
        """Check against existing security infrastructure"""
        # Check if IP is blocked
        if BlockedIP.objects.filter(ip_address=client_ip, is_active=True).exists():
            self.risk_score += 50
            self.risk_factors.append("Submission from blocked IP address")
        
        # Check for recent blocked attempts from this IP
        recent_blocks = BlockedAttempt.objects.filter(
            ip_address=client_ip,
            timestamp__gte=timezone.now() - timedelta(days=7)
        ).count()
        
        if recent_blocks > 0:
            self.risk_score += 25
            self.risk_factors.append(f"Recent blocked attempts: {recent_blocks}")
        
        # Check user agent for common bot patterns
        if user_agent:
            bot_patterns = ['bot', 'crawler', 'spider', 'scraper', 'curl', 'wget']
            if any(pattern in user_agent.lower() for pattern in bot_patterns):
                self.risk_score += 30
                self.risk_factors.append("Suspicious user agent detected")
    
    def get_risk_level(self, score):
        """Get risk level description based on score"""
        if score >= 70:
            return "HIGH"
        elif score >= 30:
            return "MEDIUM"
        else:
            return "LOW"
    
    def should_flag_report(self, risk_score):
        """Determine if report should be flagged for admin review"""
        return risk_score >= 70
