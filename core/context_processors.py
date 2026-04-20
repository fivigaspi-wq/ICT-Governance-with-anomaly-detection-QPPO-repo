from core.models import PhishingAlert

def phishing_alerts_context(request):
    """
    Context processor to make unresolved phishing alerts count available globally
    """
    if request.user.is_authenticated and request.user.role == 'admin':
        unresolved_phishing_alerts = PhishingAlert.objects.filter(reviewed=False).count()
        return {
            'unresolved_phishing_alerts': unresolved_phishing_alerts
        }
    return {}
