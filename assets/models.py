from django.conf import settings
from django.db import models
from django.utils import timezone


class AssetReport(models.Model):
    STATUS_DRAFT = "draft"
    STATUS_SUBMITTED = "submitted"
    STATUS_REVIEWED = "reviewed"
    STATUS_FLAGGED = "flagged"

    STATUS_CHOICES = [
        (STATUS_DRAFT, "Draft"),
        (STATUS_SUBMITTED, "Submitted"),
        (STATUS_REVIEWED, "Reviewed"),
        (STATUS_FLAGGED, "Flagged for Review"),
    ]

    COMPUTER_DESKTOP = "Desktop"
    COMPUTER_LAPTOP = "Laptop"
    COMPUTER_SERVER = "Server"
    COMPUTER_TABLET = "Tablet"

    COMPUTER_TYPE_CHOICES = [
        (COMPUTER_DESKTOP, "Desktop"),
        (COMPUTER_LAPTOP, "Laptop"),
        (COMPUTER_SERVER, "Server"),
        (COMPUTER_TABLET, "Tablet"),
    ]

    ACQ_ISSUED = "Issued"
    ACQ_LOANED = "Loaned"
    ACQ_PURCHASED = "Purchased"
    ACQ_DONATED = "Donated"

    ACQUISITION_TYPE_CHOICES = [
        (ACQ_ISSUED, "Issued"),
        (ACQ_LOANED, "Loaned"),
        (ACQ_PURCHASED, "Purchased"),
        (ACQ_DONATED, "Donated"),
    ]

    REMARKS_OPERATIONAL = "Operational"
    REMARKS_FOR_REPAIR = "For Repair"
    REMARKS_CONDEMNED = "Condemned"
    REMARKS_MISSING = "Missing"

    REMARKS_CHOICES = [
        (REMARKS_OPERATIONAL, "Operational"),
        (REMARKS_FOR_REPAIR, "For Repair"),
        (REMARKS_CONDEMNED, "Condemned"),
        (REMARKS_MISSING, "Missing"),
    ]

    CYB_INSTALLED = "Installed"
    CYB_NOT_INSTALLED = "Not Installed"
    CYB_ERROR = "Installation Error"
    CYB_NA = "N/A"

    CYBEREASON_STATUS_CHOICES = [
        (CYB_INSTALLED, "Installed"),
        (CYB_NOT_INSTALLED, "Not Installed"),
        (CYB_ERROR, "Installation Error"),
        (CYB_NA, "N/A"),
    ]

    submitted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="asset_reports"
    )
    session_group = models.CharField(max_length=36, null=True, blank=True, help_text="Group ID for reports submitted in the same session")
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default=STATUS_DRAFT)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    reviewed_at = models.DateTimeField(null=True, blank=True)
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="reviewed_reports",
    )
    admin_remarks = models.TextField(blank=True)

    # Phishing detection fields
    risk_score = models.IntegerField(default=0, help_text="Risk score from phishing detection (0-100)")
    phishing_flag = models.BooleanField(default=False, help_text="Flagged for potential phishing")
    risk_factors = models.JSONField(default=dict, blank=True, help_text="JSON object containing risk factors")
    last_risk_assessment = models.DateTimeField(null=True, blank=True, help_text="Last time phishing analysis was performed")
    client_ip = models.GenericIPAddressField(null=True, blank=True, help_text="IP address of submitter")
    user_agent = models.TextField(blank=True, help_text="User agent string of submitter")

    division_office = models.CharField(max_length=255)
    section = models.CharField(max_length=255)
    computer_type = models.CharField(max_length=20, choices=COMPUTER_TYPE_CHOICES)
    unit_name = models.CharField(max_length=255)

    os = models.CharField(max_length=255, verbose_name="Operating System")
    pnp_certified_is = models.CharField(max_length=255, verbose_name="PNP Certified Information System")
    antivirus = models.CharField(max_length=255, verbose_name="Licensed Anti-virus")
    office_productivity = models.CharField(max_length=255, verbose_name="Office Productivity Software")
    other_is = models.CharField(max_length=255, verbose_name="Other PNP IS / Applications", blank=True)

    processor_series = models.CharField(max_length=255)
    processor_speed = models.CharField(max_length=100)

    memory_frequency = models.CharField(max_length=100)
    memory_capacity = models.CharField(max_length=100)

    hdd_connector = models.CharField(max_length=100, verbose_name="Connector Type")
    hdd_size = models.CharField(max_length=100, verbose_name="Size")

    graphics_adapter = models.CharField(max_length=255)
    vram_capacity = models.CharField(max_length=100)

    monitor_type = models.CharField(max_length=100)
    monitor_size = models.CharField(max_length=100)

    acquisition_type = models.CharField(max_length=20, choices=ACQUISITION_TYPE_CHOICES)
    year_acquired = models.CharField(max_length=10)

    remarks = models.CharField(max_length=20, choices=REMARKS_CHOICES)
    serial_number = models.CharField(max_length=255, verbose_name="Serial Number / CPU UUID")
    issued_to = models.CharField(max_length=255)
    viber_number = models.CharField(max_length=50)

    cybereason_status = models.CharField(
        max_length=20, choices=CYBEREASON_STATUS_CHOICES, verbose_name="Cybereason Installation Status"
    )

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.unit_name} - {self.division_office} ({self.status})"

    def get_risk_level(self):
        """Get risk level description based on risk score"""
        if self.risk_score >= 70:
            return "HIGH"
        elif self.risk_score >= 30:
            return "MEDIUM"
        else:
            return "LOW"

