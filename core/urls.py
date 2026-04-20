
from django.urls import path

from . import views

urlpatterns = [
    path("login/", views.login_view, name="login"),
    path("logout/", views.logout_view, name="logout"),
    path("admin-dashboard/", views.admin_dashboard, name="admin-dashboard"),
    path("export-reports-excel/", views.export_reports_excel, name="export-reports-excel"),
    path("phishing-dashboard/", views.phishing_dashboard, name="phishing-dashboard"),
    path("phishing-alerts/", views.phishing_alerts, name="phishing-alerts"),
    path("phishing-alerts/<int:alert_id>/mark-reviewed/", views.mark_phishing_alert_reviewed, name="mark-phishing-alert-reviewed"),
    path("admin-users/", views.admin_user_list, name="admin-user-list"),
    path("admin-users/create/", views.admin_user_create, name="admin-user-create"),
    path(
        "admin-users/<int:pk>/edit/",
        views.admin_user_edit,
        name="admin-user-edit",
    ),
    path(
        "admin-users/<int:pk>/toggle-active/",
        views.admin_user_deactivate,
        name="admin-user-deactivate",
    ),
    
    # Security/Blocker Management URLs
    path("security/", views.security_dashboard, name="security-dashboard"),
    path("security/blocked-ips/", views.blocked_ip_list, name="blocked-ip-list"),
    path("security/blocked-ips/create/", views.blocked_ip_create, name="blocked-ip-create"),
    path("security/blocked-ips/<int:pk>/edit/", views.blocked_ip_edit, name="blocked-ip-edit"),
    path("security/blocked-ips/<int:pk>/delete/", views.blocked_ip_delete, name="blocked-ip-delete"),
    
    path("security/blocked-domains/", views.blocked_domain_list, name="blocked-domain-list"),
    path("security/blocked-domains/create/", views.blocked_domain_create, name="blocked-domain-create"),
    path("security/blocked-domains/<int:pk>/edit/", views.blocked_domain_edit, name="blocked-domain-edit"),
    path("security/blocked-domains/<int:pk>/delete/", views.blocked_domain_delete, name="blocked-domain-delete"),
    path("security/blocked-domains/sync/", views.sync_blocked_domains, name="sync-domains"),
    
    path("security/blocked-attempts/", views.blocked_attempts_list, name="blocked-attempts-list"),
    path("security/clear-attempts/", views.clear_blocked_attempts, name="clear-blocked-attempts"),
]
