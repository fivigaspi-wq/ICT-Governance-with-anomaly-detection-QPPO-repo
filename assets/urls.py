
from django.urls import path

from . import views

urlpatterns = [
    # Field user views
    path("dashboard/", views.user_dashboard, name="user-dashboard"),
    path("reports/new/", views.report_create, name="report-create"),
    path("reports/<int:pk>/edit/", views.report_edit, name="report-edit"),
    path("reports/<int:pk>/submit/", views.report_submit, name="report-submit"),
    path("reports/<int:pk>/", views.report_detail, name="report-detail"),
    path("reports/<int:pk>/delete/", views.report_delete, name="report-delete"),
    path("reports/group/<int:pk>/", views.report_group_detail, name="report-group-detail"),

    # Admin report views
    path("admin-reports/", views.admin_report_list, name="admin-report-list"),
    path("admin-reports/<int:pk>/", views.admin_report_detail, name="admin-report-detail"),
    path("admin-reports/<int:pk>/review/", views.admin_report_review, name="admin-report-review"),
    path("admin-reports/group/<int:pk>/", views.admin_report_group_detail, name="admin-report-group-detail"),
]
