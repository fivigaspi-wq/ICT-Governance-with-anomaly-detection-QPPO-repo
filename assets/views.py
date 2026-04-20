from django.contrib import messages
from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods
from django.utils import timezone
import uuid

from core.decorators import admin_required, field_user_required
from core.services import PhishingDetectionService
from core.models import PhishingAlert, RiskAssessmentLog
from .forms import AssetReportForm
from .models import AssetReport


@field_user_required
def user_dashboard(request):
    reports = AssetReport.objects.filter(submitted_by=request.user)
    status_filter = request.GET.get("status", "").strip()
    if status_filter:
        reports = reports.filter(status=status_filter)

    # Group reports by session_group for display
    report_groups = {}
    individual_reports = []
    grouped_report_ids = set()  # Track IDs of reports that are in groups
    
    for report in reports:
        if report.session_group:
            if report.session_group not in report_groups:
                # Get all reports in this session group for this user
                group_reports = AssetReport.objects.filter(
                    session_group=report.session_group,
                    submitted_by=request.user
                ).order_by('created_at')
                report_groups[report.session_group] = {
                    'representative': report,  # Use the first report as representative
                    'all_reports': group_reports,
                    'count': group_reports.count()
                }
                # Add all report IDs from this group to the set
                grouped_report_ids.update(group_reports.values_list('id', flat=True))
        else:
            # Only add to individual_reports if not part of any group
            individual_reports.append(report)

    # Combine groups and individual reports, sort by creation date
    combined_reports = []
    for group_data in report_groups.values():
        combined_reports.append(('group', group_data))
    for report in individual_reports:
        combined_reports.append(('individual', report))
    
    # Sort by the creation date of the representative/individual report
    combined_reports.sort(key=lambda x: x[1]['representative'].created_at if x[0] == 'group' else x[1].created_at, reverse=True)

    # Manual pagination for combined results
    from django.core.paginator import Paginator
    paginator = Paginator(combined_reports, 20)
    page_number = request.GET.get("page")
    page_obj = paginator.get_page(page_number)

    return render(
        request,
        "assets/user_dashboard.html",
        {
            "page_obj": page_obj,
            "status_filter": status_filter,
        },
    )


@field_user_required
@require_http_methods(["GET", "POST"])
def report_create(request):
    if request.user.role == "admin":
        return redirect("admin-dashboard")

    if request.method == "POST":
        form = AssetReportForm(request.POST)
        action = request.POST.get("action", "save_draft")
        if form.is_valid():
            report: AssetReport = form.save(commit=False)
            report.submitted_by = request.user
            
            # Handle session grouping
            if action == "add_another":
                # Get existing session group or create new one
                session_group = request.session.get('report_session_group')
                if not session_group:
                    session_group = str(uuid.uuid4())
                    request.session['report_session_group'] = session_group
                report.session_group = session_group
                report.status = AssetReport.STATUS_DRAFT
                messages.success(request, "Report saved. You can add another report.")
            elif action == "submit":
                # If submitting, check if there's an existing session group
                session_group = request.session.get('report_session_group')
                if session_group:
                    report.session_group = session_group
                    # Submit ALL reports in this session group
                    AssetReport.objects.filter(
                        session_group=session_group,
                        status=AssetReport.STATUS_DRAFT
                    ).update(status=AssetReport.STATUS_SUBMITTED)
                    # Clear session group after final submission
                    del request.session['report_session_group']
                report.status = AssetReport.STATUS_SUBMITTED
            else:  # save_draft
                report.status = AssetReport.STATUS_DRAFT
            
            # Store client IP and user agent for phishing detection
            report.client_ip = request.META.get('REMOTE_ADDR')
            report.user_agent = request.META.get('HTTP_USER_AGENT', '')[:500]
            
            report.save()
            
            # Run phishing detection if report is submitted
            if action == "submit":
                # Get all reports in the session group to run phishing detection
                if session_group:
                    group_reports = AssetReport.objects.filter(session_group=session_group)
                else:
                    group_reports = [report]
                
                for group_report in group_reports:
                    phishing_service = PhishingDetectionService()
                    risk_score, risk_factors, phishing_flag = phishing_service.analyze_report(
                        group_report, group_report.client_ip, group_report.user_agent
                    )
                    
                    # Update report with phishing detection results
                    group_report.risk_score = risk_score
                    group_report.phishing_flag = phishing_flag
                    group_report.risk_factors = risk_factors
                    group_report.last_risk_assessment = timezone.now()
                    
                    # Auto-flag high-risk reports
                    if phishing_flag:
                        group_report.status = AssetReport.STATUS_FLAGGED
                        messages.warning(request, f"Report {group_report.unit_name} flagged for security review.")
                    
                    group_report.save(update_fields=['risk_score', 'phishing_flag', 'risk_factors', 
                                                     'last_risk_assessment', 'status'])
                    
                    # Create phishing alert if high risk
                    if phishing_flag:
                        alert_level = "high" if risk_score >= 70 else "medium" if risk_score >= 30 else "low"
                        PhishingAlert.objects.create(
                            report=group_report,
                            risk_score=risk_score,
                            alert_level=alert_level,
                            risk_factors=risk_factors,
                            client_ip=group_report.client_ip,
                            user_agent=group_report.user_agent
                        )
                    
                    # Log risk assessment
                    RiskAssessmentLog.objects.create(
                        report=group_report,
                        previous_score=0,
                        new_score=risk_score,
                        assessment_method="automatic_submission",
                        risk_factors=risk_factors,
                        assessed_by=request.user,
                        client_ip=group_report.client_ip
                    )
                
                if not any(r.phishing_flag for r in group_reports):
                    messages.success(request, f"{len(group_reports)} report(s) submitted successfully.")
                
                return redirect("user-dashboard")
            elif action == "add_another":
                # Stay on the same page to add another report
                form = AssetReportForm()
                return render(request, "assets/report_form.html", {"form": form})
            else:
                messages.success(request, "Report saved successfully.")
            
            return redirect("user-dashboard")
    else:
        form = AssetReportForm()

    return render(request, "assets/report_form.html", {"form": form})


@field_user_required
@require_http_methods(["GET", "POST"])
def report_edit(request, pk):
    report = get_object_or_404(
        AssetReport, pk=pk, submitted_by=request.user, status=AssetReport.STATUS_DRAFT
    )
    if request.method == "POST":
        form = AssetReportForm(request.POST, instance=report)
        if form.is_valid():
            form.save()
            messages.success(request, "Draft report updated successfully.")
            return redirect("user-dashboard")
    else:
        form = AssetReportForm(instance=report)

    return render(request, "assets/report_form.html", {"form": form, "report": report})


@field_user_required
@require_http_methods(["POST"])
def report_submit(request, pk):
    report = get_object_or_404(
        AssetReport, pk=pk, submitted_by=request.user, status=AssetReport.STATUS_DRAFT
    )
    report.status = AssetReport.STATUS_SUBMITTED
    report.save(update_fields=["status"])
    messages.success(request, "Report submitted for review.")
    return redirect("user-dashboard")


@field_user_required
def report_group_detail(request, pk):
    """Show all reports in a session group for the user"""
    representative_report = get_object_or_404(AssetReport, pk=pk, submitted_by=request.user)
    
    if not representative_report.session_group:
        # If no session group, redirect to regular detail view
        return redirect("report-detail", pk=pk)
    
    # Get all reports in this session group
    group_reports = AssetReport.objects.filter(
        session_group=representative_report.session_group,
        submitted_by=request.user
    ).order_by('created_at')
    
    return render(request, "assets/report_group_detail.html", {
        "representative_report": representative_report,
        "group_reports": group_reports,
        "group_count": group_reports.count(),
    })


@field_user_required
def report_detail(request, pk):
    report = get_object_or_404(AssetReport, pk=pk, submitted_by=request.user)
    return render(request, "assets/report_detail.html", {"report": report})


@field_user_required
@require_http_methods(["POST"])
def report_delete(request, pk):
    report = get_object_or_404(
        AssetReport, pk=pk, submitted_by=request.user, status=AssetReport.STATUS_DRAFT
    )
    report.delete()
    messages.success(request, "Draft report deleted.")
    return redirect("user-dashboard")


@admin_required
def admin_report_list(request):
    query = request.GET.get("q", "").strip()
    division = request.GET.get("division", "").strip()
    user_id = request.GET.get("user", "").strip()

    # Get reports by status with grouping
    draft_reports = AssetReport.objects.filter(status=AssetReport.STATUS_DRAFT)
    submitted_reports = AssetReport.objects.filter(status=AssetReport.STATUS_SUBMITTED)
    reviewed_reports = AssetReport.objects.filter(status=AssetReport.STATUS_REVIEWED)

    # Apply filters to each status group
    if query:
        draft_reports = draft_reports.filter(
            Q(unit_name__icontains=query) |
            Q(division_office__icontains=query) |
            Q(section__icontains=query) |
            Q(serial_number__icontains=query) |
            Q(issued_to__icontains=query)
        )
        submitted_reports = submitted_reports.filter(
            Q(unit_name__icontains=query) |
            Q(division_office__icontains=query) |
            Q(section__icontains=query) |
            Q(serial_number__icontains=query) |
            Q(issued_to__icontains=query)
        )
        reviewed_reports = reviewed_reports.filter(
            Q(unit_name__icontains=query) |
            Q(division_office__icontains=query) |
            Q(section__icontains=query) |
            Q(serial_number__icontains=query) |
            Q(issued_to__icontains=query)
        )
    
    if division:
        draft_reports = draft_reports.filter(division_office__icontains=division)
        submitted_reports = submitted_reports.filter(division_office__icontains=division)
        reviewed_reports = reviewed_reports.filter(division_office__icontains=division)
    
    if user_id:
        draft_reports = draft_reports.filter(submitted_by_id=user_id)
        submitted_reports = submitted_reports.filter(submitted_by_id=user_id)
        reviewed_reports = reviewed_reports.filter(submitted_by_id=user_id)

    # Order by most recent but don't slice yet
    draft_reports = draft_reports.order_by('-created_at')
    submitted_reports = submitted_reports.order_by('-created_at')
    reviewed_reports = reviewed_reports.order_by('-created_at')

    # Group submitted reports by session_group for display
    submitted_groups = {}
    grouped_report_ids = set()  # Track IDs of reports that are in groups
    
    for report in submitted_reports:
        if report.session_group:
            if report.session_group not in submitted_groups:
                # Get all reports in this session group
                group_reports = AssetReport.objects.filter(
                    session_group=report.session_group,
                    status=AssetReport.STATUS_SUBMITTED
                ).order_by('created_at')
                submitted_groups[report.session_group] = {
                    'representative': report,  # Use the first report as representative
                    'all_reports': group_reports,
                    'count': group_reports.count()
                }
                # Add all report IDs from this group to the set
                grouped_report_ids.update(group_reports.values_list('id', flat=True))
    
    # Filter out individual reports that are already part of groups
    submitted_reports = submitted_reports.exclude(id__in=grouped_report_ids)
    
    # Create paginators for each report type (3 per page)
    draft_paginator = Paginator(draft_reports, 3)
    submitted_paginator = Paginator(submitted_reports, 3)
    reviewed_paginator = Paginator(reviewed_reports, 3)
    
    # Get current page numbers from request
    draft_page = request.GET.get('draft_page', 1)
    submitted_page = request.GET.get('submitted_page', 1)
    reviewed_page = request.GET.get('reviewed_page', 1)
    
    # Get page objects
    draft_page_obj = draft_paginator.get_page(draft_page)
    submitted_page_obj = submitted_paginator.get_page(submitted_page)
    reviewed_page_obj = reviewed_paginator.get_page(reviewed_page)

    return render(
        request,
        "assets/admin_report_list.html",
        {
            "draft_reports": draft_page_obj,
            "submitted_reports": submitted_page_obj,
            "reviewed_reports": reviewed_page_obj,
            "submitted_groups": submitted_groups,
            "draft_count": draft_reports.count(),
            "submitted_count": submitted_reports.count(),
            "reviewed_count": reviewed_reports.count(),
            "query": query,
            "division": division,
            "user_id": user_id,
            "draft_page": draft_page,
            "submitted_page": submitted_page,
            "reviewed_page": reviewed_page,
        },
    )


@admin_required
def admin_report_group_detail(request, pk):
    """Show all reports in a session group for admin"""
    representative_report = get_object_or_404(AssetReport, pk=pk)
    
    if not representative_report.session_group:
        # If no session group, redirect to regular detail view
        return redirect("admin-report-detail", pk=pk)
    
    # Get all reports in this session group
    group_reports = AssetReport.objects.filter(
        session_group=representative_report.session_group
    ).order_by('created_at')
    
    return render(request, "assets/admin_report_group_detail.html", {
        "representative_report": representative_report,
        "group_reports": group_reports,
        "group_count": group_reports.count(),
    })


@admin_required
def admin_report_detail(request, pk):
    report = get_object_or_404(AssetReport, pk=pk)
    return render(request, "assets/admin_report_detail.html", {"report": report})


@admin_required
@require_http_methods(["POST"])
def admin_report_review(request, pk):
    report = get_object_or_404(AssetReport, pk=pk)
    remarks = request.POST.get("admin_remarks", "").strip()

    from django.utils import timezone

    report.admin_remarks = remarks
    report.status = AssetReport.STATUS_REVIEWED
    report.reviewed_at = timezone.now()
    report.reviewed_by = request.user
    report.save(
        update_fields=["admin_remarks", "status", "reviewed_at", "reviewed_by"]
    )
    messages.success(request, "Report marked as reviewed.")
    return redirect("admin-report-detail", pk=report.pk)
