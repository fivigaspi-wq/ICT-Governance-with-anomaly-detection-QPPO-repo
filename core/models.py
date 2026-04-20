from django.contrib.auth.models import AbstractUser
from django.db import models
from django.utils import timezone


class User(AbstractUser):
    ROLE_ADMIN = "admin"
    ROLE_USER = "user"

    ROLE_CHOICES = [
        (ROLE_ADMIN, "Admin"),
        (ROLE_USER, "Field User"),
    ]

    role = models.CharField(max_length=10, choices=ROLE_CHOICES, default=ROLE_USER)
    division_office = models.CharField(max_length=255, blank=True)
    section = models.CharField(max_length=255, blank=True)
    viber_number = models.CharField(max_length=50, blank=True)
    is_online = models.BooleanField(default=False)
    last_seen = models.DateTimeField(default=timezone.now)

    def __str__(self) -> str:
        return f"{self.username} ({self.get_role_display()})"


class BlockedIP(models.Model):
    """Model to store blocked IP addresses for security"""
    ip_address = models.CharField(max_length=45, unique=True, help_text="IP address to block (IPv4 or IPv6)")
    reason = models.CharField(max_length=255, blank=True, help_text="Reason for blocking")
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='blocked_ips')
    is_active = models.BooleanField(default=True, help_text="Whether this block is currently active")

    class Meta:
        verbose_name = "Blocked IP"
        verbose_name_plural = "Blocked IPs"
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.ip_address} - {self.reason or 'No reason'}"


class BlockedDomain(models.Model):
    """Model to store blocked domain names for security"""
    domain = models.CharField(max_length=255, unique=True, help_text="Domain name to block")
    reason = models.CharField(max_length=255, blank=True, help_text="Reason for blocking")
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='blocked_domains')
    is_active = models.BooleanField(default=True, help_text="Whether this block is currently active")

    class Meta:
        verbose_name = "Blocked Domain"
        verbose_name_plural = "Blocked Domains"
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.domain} - {self.reason or 'No reason'}"


class BlockedAttempt(models.Model):
    """Model to log blocked access attempts for monitoring and notifications"""
    ip_address = models.CharField(max_length=45, help_text="IP address that was blocked")
    domain = models.CharField(max_length=255, blank=True, help_text="Domain that was blocked if applicable")
    user_agent = models.TextField(blank=True, help_text="User agent string from the request")
    path = models.CharField(max_length=255, help_text="Requested path")
    method = models.CharField(max_length=10, help_text="HTTP method (GET, POST, etc.)")
    timestamp = models.DateTimeField(auto_now_add=True)
    blocked_by_ip = models.BooleanField(default=False, help_text="Whether blocked by IP or domain")
    referer = models.URLField(blank=True, help_text="HTTP referer if available")

    class Meta:
        verbose_name = "Blocked Attempt"
        verbose_name_plural = "Blocked Attempts"
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['ip_address']),
            models.Index(fields=['timestamp']),
            models.Index(fields=['blocked_by_ip']),
        ]

    def __str__(self):
        return f"Blocked attempt from {self.ip_address} at {self.timestamp}"


class PhishingAlert(models.Model):
    """Model to track phishing detection alerts"""
    ALERT_LEVEL_LOW = "low"
    ALERT_LEVEL_MEDIUM = "medium"
    ALERT_LEVEL_HIGH = "high"
    
    ALERT_LEVEL_CHOICES = [
        (ALERT_LEVEL_LOW, "Low Risk"),
        (ALERT_LEVEL_MEDIUM, "Medium Risk"),
        (ALERT_LEVEL_HIGH, "High Risk"),
    ]
    
    report = models.ForeignKey('assets.AssetReport', on_delete=models.CASCADE, related_name='phishing_alerts')
    risk_score = models.IntegerField(help_text="Risk score from phishing detection (0-100)")
    alert_level = models.CharField(max_length=10, choices=ALERT_LEVEL_CHOICES)
    risk_factors = models.JSONField(default=dict, help_text="JSON object containing risk factors")
    client_ip = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    reviewed = models.BooleanField(default=False, help_text="Whether this alert has been reviewed by admin")
    reviewed_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='reviewed_phishing_alerts')
    reviewed_at = models.DateTimeField(null=True, blank=True)
    admin_notes = models.TextField(blank=True, help_text="Admin notes about this alert")
    
    class Meta:
        verbose_name = "Phishing Alert"
        verbose_name_plural = "Phishing Alerts"
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['alert_level']),
            models.Index(fields=['created_at']),
            models.Index(fields=['reviewed']),
        ]
    
    def __str__(self):
        return f"Phishing Alert for {self.report.unit_name} - {self.alert_level.upper()}"


class SuspiciousPattern(models.Model):
    """Model to store configurable suspicious patterns for phishing detection"""
    PATTERN_TYPE_URL = "url"
    PATTERN_TYPE_KEYWORD = "keyword"
    PATTERN_TYPE_EMAIL = "email"
    PATTERN_TYPE_DOMAIN = "domain"
    
    PATTERN_TYPE_CHOICES = [
        (PATTERN_TYPE_URL, "URL Pattern"),
        (PATTERN_TYPE_KEYWORD, "Keyword"),
        (PATTERN_TYPE_EMAIL, "Email Pattern"),
        (PATTERN_TYPE_DOMAIN, "Domain Pattern"),
    ]
    
    pattern_type = models.CharField(max_length=10, choices=PATTERN_TYPE_CHOICES)
    pattern = models.CharField(max_length=500, help_text="Regex pattern or keyword to match")
    risk_score = models.IntegerField(default=10, help_text="Risk score to add when pattern matches")
    description = models.CharField(max_length=255, help_text="Description of what this pattern detects")
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    
    class Meta:
        verbose_name = "Suspicious Pattern"
        verbose_name_plural = "Suspicious Patterns"
        ordering = ['pattern_type', 'pattern']
        indexes = [
            models.Index(fields=['pattern_type']),
            models.Index(fields=['is_active']),
        ]
    
    def __str__(self):
        return f"{self.get_pattern_type_display()}: {self.pattern}"


class RiskAssessmentLog(models.Model):
    """Model to log risk assessments for audit trail"""
    report = models.ForeignKey('assets.AssetReport', on_delete=models.CASCADE, related_name='risk_assessment_logs')
    previous_score = models.IntegerField(null=True, blank=True)
    new_score = models.IntegerField()
    assessment_method = models.CharField(max_length=50, help_text="Method used for assessment")
    risk_factors = models.JSONField(default=dict)
    assessed_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='performed_assessments')
    client_ip = models.GenericIPAddressField(null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        verbose_name = "Risk Assessment Log"
        verbose_name_plural = "Risk Assessment Logs"
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['report']),
            models.Index(fields=['timestamp']),
            models.Index(fields=['new_score']),
        ]
    
    def __str__(self):
        return f"Risk Assessment for {self.report.unit_name}: {self.previous_score} → {self.new_score}"
