from django import forms

from .models import AssetReport


class AssetReportForm(forms.ModelForm):
    class Meta:
        model = AssetReport
        exclude = [
            "submitted_by",
            "status",
            "created_at",
            "updated_at",
            "reviewed_at",
            "reviewed_by",
            "admin_remarks",
            # Phishing detection fields (handled automatically)
            "risk_score",
            "phishing_flag",
            "risk_factors",
            "last_risk_assessment",
            "client_ip",
            "user_agent",
        ]

        widgets = {
            "computer_type": forms.Select(),
            "acquisition_type": forms.Select(),
            "remarks": forms.Select(),
            "cybereason_status": forms.Select(),
        }

