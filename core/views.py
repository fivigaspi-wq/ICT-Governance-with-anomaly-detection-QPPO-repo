from django.contrib import messages
from django.contrib.auth import authenticate, login, logout, get_user_model
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from datetime import datetime
from django.utils import timezone

from assets.models import AssetReport
from core.models import PhishingAlert
from .decorators import admin_required
from .forms import UserCreateForm, UserUpdateForm

User = get_user_model()


@require_http_methods(["GET", "POST"])
def login_view(request):
    # Landing page is always login; do not redirect authenticated users away from /
    if request.user.is_authenticated and request.method == "GET":
        # Let them see the login page with option to go to dashboard
        return render(
            request,
            "core/login.html",
            {"already_logged_in": True, "is_admin": getattr(request.user, "role", None) == "admin"},
        )

    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")

        user = authenticate(request, username=username, password=password)
        if user is not None:
            if not user.is_active:
                messages.error(request, "Your account has been deactivated.")
                return render(request, "core/login.html")

            login(request, user)
            user.is_online = True
            from django.utils import timezone

            user.last_seen = timezone.now()
            user.save(update_fields=["is_online", "last_seen"])

            if getattr(user, "role", None) == "admin":
                return redirect("admin-dashboard")
            return redirect("user-dashboard")

        messages.error(request, "Invalid username or password.")

    return render(request, "core/login.html")


@require_http_methods(["POST", "GET"])
def logout_view(request):
    if request.user.is_authenticated:
        request.user.is_online = False
        request.user.save(update_fields=["is_online"])
    logout(request)
    return redirect("login")


@admin_required
def admin_dashboard(request):
    # Report statistics
    total_reports = AssetReport.objects.count()
    draft_reports = AssetReport.objects.filter(status=AssetReport.STATUS_DRAFT).count()
    submitted_reports = AssetReport.objects.filter(
        status=AssetReport.STATUS_SUBMITTED
    ).count()
    reviewed_reports = AssetReport.objects.filter(
        status=AssetReport.STATUS_REVIEWED
    ).count()
    
    # Phishing alert count for badge
    unresolved_phishing_alerts = PhishingAlert.objects.filter(reviewed=False).count()

    # Online / offline users (field users only)
    online_users = User.objects.filter(
        role=User.ROLE_USER, is_online=True
    ).order_by("-last_seen")
    offline_users = User.objects.filter(
        role=User.ROLE_USER, is_online=False
    ).order_by("-last_seen")

    context = {
        "total_reports": total_reports,
        "draft_reports": draft_reports,
        "submitted_reports": submitted_reports,
        "reviewed_reports": reviewed_reports,
        "unresolved_phishing_alerts": unresolved_phishing_alerts,
        "online_users": online_users,
        "offline_users": offline_users,
    }
    
    # Make unresolved_phishing_alerts available to base template
    request.session['unresolved_phishing_alerts'] = unresolved_phishing_alerts
    
    return render(request, "core/admin_dashboard.html", context)


@admin_required
def admin_user_list(request):
    query = request.GET.get("q", "").strip()
    users = User.objects.filter(role=User.ROLE_USER)
    if query:
        users = users.filter(
            Q(username__icontains=query)
            | Q(first_name__icontains=query)
            | Q(last_name__icontains=query)
            | Q(division_office__icontains=query)
            | Q(section__icontains=query)
        )

    paginator = Paginator(users.order_by("username"), 20)
    page_number = request.GET.get("page")
    page_obj = paginator.get_page(page_number)

    return render(
        request,
        "core/admin_user_list.html",
        {
            "page_obj": page_obj,
            "query": query,
        },
    )


@admin_required
@require_http_methods(["GET", "POST"])
def admin_user_create(request):
    if request.method == "POST":
        form = UserCreateForm(request.POST)
        if form.is_valid():
            user = form.save()
            messages.success(request, f"User {user.username} created successfully.")
            return redirect("admin-user-list")
    else:
        form = UserCreateForm(initial={"role": User.ROLE_USER})

    return render(request, "core/admin_user_form.html", {"form": form, "mode": "create"})


@admin_required
@require_http_methods(["GET", "POST"])
def admin_user_edit(request, pk):
    user = get_object_or_404(User, pk=pk, role=User.ROLE_USER)
    if request.method == "POST":
        form = UserUpdateForm(request.POST, instance=user)
        if form.is_valid():
            form.save()
            messages.success(request, f"User {user.username} updated successfully.")
            return redirect("admin-user-list")
    else:
        form = UserUpdateForm(instance=user)

    return render(
        request,
        "core/admin_user_form.html",
        {
            "form": form,
            "mode": "edit",
            "user_obj": user,
        },
    )


@admin_required
@require_http_methods(["POST"])
def admin_user_deactivate(request, pk):
    user = get_object_or_404(User, pk=pk, role=User.ROLE_USER)
    user.is_active = not user.is_active
    user.save(update_fields=["is_active"])
    state = "activated" if user.is_active else "deactivated"
    messages.success(request, f"User {user.username} has been {state}.")
    return redirect("admin-user-list")


@admin_required
def phishing_dashboard(request):
    """Phishing detection dashboard with statistics and analytics"""
    from django.utils import timezone
    from datetime import timedelta
    from django.db.models import Count, Q
    
    # Basic statistics
    total_reports = AssetReport.objects.count()
    flagged_reports = AssetReport.objects.filter(status=AssetReport.STATUS_FLAGGED).count()
    high_risk_reports = AssetReport.objects.filter(risk_score__gte=70).count()
    medium_risk_reports = AssetReport.objects.filter(risk_score__gte=30, risk_score__lt=70).count()
    low_risk_reports = AssetReport.objects.filter(risk_score__lt=30).count()
    unresolved_phishing_alerts = PhishingAlert.objects.filter(reviewed=False).count()
    
    # Recent high-risk reports (last 10)
    high_risk_reports_list = AssetReport.objects.filter(
        risk_score__gte=70
    ).order_by('-created_at')[:10]
    
    # Detection statistics
    today = timezone.now().date()
    today_detections = PhishingAlert.objects.filter(created_at__date=today).count()
    
    week_ago = timezone.now() - timedelta(days=7)
    week_detections = PhishingAlert.objects.filter(created_at__gte=week_ago).count()
    
    # Risk distribution percentages
    if total_reports > 0:
        low_risk_percentage = round((low_risk_reports / total_reports) * 100)
        medium_risk_percentage = round((medium_risk_reports / total_reports) * 100)
        high_risk_percentage = round((high_risk_reports / total_reports) * 100)
    else:
        low_risk_percentage = medium_risk_percentage = high_risk_percentage = 0
    
    # Simulated detection metrics (in real implementation, these would be calculated)
    detection_rate = 85 if high_risk_reports > 0 else 95
    false_positive_rate = 5 if medium_risk_reports > 0 else 2
    weekly_average = round(week_detections / 7, 1) if week_detections > 0 else 0
    peak_time = "14:00-16:00"
    common_risk_factor = "Suspicious URLs"
    total_analyzed = total_reports
    total_detections = high_risk_reports + medium_risk_reports
    
    context = {
        'total_reports': total_reports,
        'flagged_reports': flagged_reports,
        'high_risk_reports': high_risk_reports,
        'medium_risk_reports': medium_risk_reports,
        'low_risk_reports': low_risk_reports,
        'unresolved_phishing_alerts': unresolved_phishing_alerts,
        'high_risk_reports_list': high_risk_reports_list,
        'today_detections': today_detections,
        'week_detections': week_detections,
        'low_risk_count': low_risk_reports,
        'medium_risk_count': medium_risk_reports,
        'high_risk_count': high_risk_reports,
        'low_risk_percentage': low_risk_percentage,
        'medium_risk_percentage': medium_risk_percentage,
        'high_risk_percentage': high_risk_percentage,
        'detection_rate': detection_rate,
        'false_positive_rate': false_positive_rate,
        'weekly_average': weekly_average,
        'peak_time': peak_time,
        'common_risk_factor': common_risk_factor,
        'total_analyzed': total_analyzed,
        'total_detections': total_detections,
    }
    
    return render(request, 'core/phishing_dashboard.html', context)


@admin_required
def phishing_alerts(request):
    """View to manage phishing alerts"""
    alerts = PhishingAlert.objects.all().order_by('-created_at')
    
    # Filter by alert level
    level = request.GET.get('level', '')
    if level:
        alerts = alerts.filter(alert_level=level)
    
    # Filter by reviewed status
    reviewed = request.GET.get('reviewed', '')
    if reviewed == 'reviewed':
        alerts = alerts.filter(reviewed=True)
    elif reviewed == 'unreviewed':
        alerts = alerts.filter(reviewed=False)
    
    paginator = Paginator(alerts, 20)
    page_number = request.GET.get("page")
    page_obj = paginator.get_page(page_number)
    
    return render(request, "core/phishing_alerts.html", {
        "page_obj": page_obj,
        "level": level,
        "reviewed": reviewed,
    })


@admin_required
@require_http_methods(["POST"])
def mark_phishing_alert_reviewed(request, alert_id):
    """Mark a phishing alert as reviewed"""
    alert = get_object_or_404(PhishingAlert, pk=alert_id)
    alert.reviewed = True
    alert.reviewed_by = request.user
    alert.reviewed_at = timezone.now()
    alert.admin_notes = request.POST.get('admin_notes', '')
    alert.save(update_fields=['reviewed', 'reviewed_by', 'reviewed_at', 'admin_notes'])
    
    messages.success(request, f"Phishing alert for {alert.report.unit_name} marked as reviewed.")
    return redirect("phishing-alerts")


@admin_required
@require_http_methods(["GET", "POST"])
def export_reports_excel(request):
    # Get selected report IDs from POST data
    if request.method == 'POST':
        selected_report_ids = request.POST.getlist('selected_reports')
        if selected_report_ids:
            # Get the selected reports
            reports = AssetReport.objects.filter(id__in=selected_report_ids).order_by('-created_at')
            
            # Also include all reports from the same session groups
            session_groups = set()
            for report in reports:
                if report.session_group:
                    session_groups.add(report.session_group)
            
            # Get all reports from the same session groups
            if session_groups:
                group_reports = AssetReport.objects.filter(session_group__in=session_groups).order_by('-created_at')
                # Combine and deduplicate reports
                reports = (reports | group_reports).distinct()
        else:
            # If no reports selected, return empty Excel
            wb = Workbook()
            ws = wb.active
            ws.title = "No Reports Selected"
            ws['A1'] = "No reports were selected for export."
            
            response = HttpResponse(content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
            filename = f"no_reports_selected_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
            response['Content-Disposition'] = f'attachment; filename="{filename}"'
            wb.save(response)
            return response
    else:
        # For backward compatibility, export all submitted reports for GET requests
        reports = AssetReport.objects.filter(status=AssetReport.STATUS_SUBMITTED).order_by('-created_at')
    
    # Create workbook and worksheet
    wb = Workbook()
    ws = wb.active
    ws.title = "Asset Reports"
    
    # Define header styles
    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
    header_alignment = Alignment(horizontal="center", vertical="center")
    
    # Define headers
    headers = [
        "Report ID", "Session Group", "Status", "Submitted By", "Created At", "Reviewed At",
        "Division/Office", "Section", "Computer Type", "Unit Name",
        "Operating System", "PNP Certified IS", "Licensed Anti-virus", 
        "Office Productivity Software", "Other PNP IS/Applications",
        "Processor Series", "Processor Speed", "Memory Frequency", "Memory Capacity",
        "HDD Connector Type", "HDD Size", "Graphics Adapter", "VRAM Capacity",
        "Monitor Type", "Monitor Size", "Acquisition Type", "Year Acquired",
        "Remarks", "Serial Number/CPU UUID", "Issued To", "Viber Number",
        "Cybereason Status", "Admin Remarks"
    ]
    
    # Write headers with styling
    for col_num, header in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col_num, value=header)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = header_alignment
    
    # Write data rows
    for row_num, report in enumerate(reports, 2):
        ws.cell(row=row_num, column=1, value=report.id)
        ws.cell(row=row_num, column=2, value=report.session_group or "")
        ws.cell(row=row_num, column=3, value=report.get_status_display())
        ws.cell(row=row_num, column=4, value=report.submitted_by.username if report.submitted_by else "")
        ws.cell(row=row_num, column=5, value=report.created_at.strftime("%Y-%m-%d %H:%M:%S") if report.created_at else "")
        ws.cell(row=row_num, column=6, value=report.reviewed_at.strftime("%Y-%m-%d %H:%M:%S") if report.reviewed_at else "")
        ws.cell(row=row_num, column=7, value=report.division_office)
        ws.cell(row=row_num, column=8, value=report.section)
        ws.cell(row=row_num, column=9, value=report.get_computer_type_display())
        ws.cell(row=row_num, column=10, value=report.unit_name)
        ws.cell(row=row_num, column=11, value=report.os)
        ws.cell(row=row_num, column=12, value=report.pnp_certified_is)
        ws.cell(row=row_num, column=13, value=report.antivirus)
        ws.cell(row=row_num, column=14, value=report.office_productivity)
        ws.cell(row=row_num, column=15, value=report.other_is)
        ws.cell(row=row_num, column=16, value=report.processor_series)
        ws.cell(row=row_num, column=17, value=report.processor_speed)
        ws.cell(row=row_num, column=18, value=report.memory_frequency)
        ws.cell(row=row_num, column=19, value=report.memory_capacity)
        ws.cell(row=row_num, column=20, value=report.hdd_connector)
        ws.cell(row=row_num, column=21, value=report.hdd_size)
        ws.cell(row=row_num, column=22, value=report.graphics_adapter)
        ws.cell(row=row_num, column=23, value=report.vram_capacity)
        ws.cell(row=row_num, column=24, value=report.monitor_type)
        ws.cell(row=row_num, column=25, value=report.monitor_size)
        ws.cell(row=row_num, column=26, value=report.get_acquisition_type_display())
        ws.cell(row=row_num, column=27, value=report.year_acquired)
        ws.cell(row=row_num, column=28, value=report.get_remarks_display())
        ws.cell(row=row_num, column=29, value=report.serial_number)
        ws.cell(row=row_num, column=30, value=report.issued_to)
        ws.cell(row=row_num, column=31, value=report.viber_number)
        ws.cell(row=row_num, column=32, value=report.get_cybereason_status_display())
        ws.cell(row=row_num, column=33, value=report.admin_remarks)
    
    # Auto-adjust column widths
    for column in ws.columns:
        max_length = 0
        column_letter = column[0].column_letter
        for cell in column:
            try:
                if len(str(cell.value)) > max_length:
                    max_length = len(str(cell.value))
            except:
                pass
        adjusted_width = min(max_length + 2, 50)
        ws.column_dimensions[column_letter].width = adjusted_width
    
    # Create response
    response = HttpResponse(content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
    if request.method == 'POST' and selected_report_ids:
        filename = f"selected_reports_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
    else:
        filename = f"asset_reports_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
    response['Content-Disposition'] = f'attachment; filename="{filename}"'
    
    wb.save(response)
    return response


# Security/Blocker Management Views
@admin_required
def security_dashboard(request):
    """Security dashboard showing blocked IPs, domains, and recent attempts"""
    from .models import BlockedIP, BlockedDomain, BlockedAttempt
    from django.utils import timezone
    from datetime import timedelta
    
    # Statistics
    total_blocked_ips = BlockedIP.objects.filter(is_active=True).count()
    total_blocked_domains = BlockedDomain.objects.filter(is_active=True).count()
    
    # Recent blocked attempts (last 24 hours)
    last_24h = timezone.now() - timedelta(hours=24)
    recent_attempts = BlockedAttempt.objects.filter(timestamp__gte=last_24h).count()
    
    # Recent blocked attempts list
    recent_blocked_attempts = BlockedAttempt.objects.order_by('-timestamp')[:10]
    
    context = {
        'total_blocked_ips': total_blocked_ips,
        'total_blocked_domains': total_blocked_domains,
        'recent_attempts': recent_attempts,
        'recent_blocked_attempts': recent_blocked_attempts,
    }
    return render(request, 'core/security_dashboard.html', context)


@admin_required
def blocked_ip_list(request):
    """List and manage blocked IP addresses"""
    from .models import BlockedIP
    
    query = request.GET.get("q", "").strip()
    blocked_ips = BlockedIP.objects.all()
    
    if query:
        blocked_ips = blocked_ips.filter(
            Q(ip_address__icontains=query) |
            Q(reason__icontains=query)
        )
    
    paginator = Paginator(blocked_ips.order_by("-created_at"), 20)
    page_number = request.GET.get("page")
    page_obj = paginator.get_page(page_number)
    
    return render(request, 'core/blocked_ip_list.html', {
        'page_obj': page_obj,
        'query': query,
    })


@admin_required
@require_http_methods(["GET", "POST"])
def blocked_ip_create(request):
    """Add a new blocked IP address"""
    from .models import BlockedIP
    from .blocker_forms import BlockedIPForm
    
    if request.method == "POST":
        form = BlockedIPForm(request.POST)
        if form.is_valid():
            blocked_ip = form.save(commit=False)
            blocked_ip.created_by = request.user
            blocked_ip.save()
            messages.success(request, f"IP {blocked_ip.ip_address} has been blocked.")
            return redirect("blocked-ip-list")
    else:
        form = BlockedIPForm()
    
    return render(request, 'core/blocked_ip_form.html', {
        'form': form,
        'mode': 'create',
    })


@admin_required
@require_http_methods(["GET", "POST"])
def blocked_ip_edit(request, pk):
    """Edit a blocked IP address"""
    from .models import BlockedIP
    from .blocker_forms import BlockedIPForm
    
    blocked_ip = get_object_or_404(BlockedIP, pk=pk)
    if request.method == "POST":
        form = BlockedIPForm(request.POST, instance=blocked_ip)
        if form.is_valid():
            form.save()
            messages.success(request, f"IP {blocked_ip.ip_address} has been updated.")
            return redirect("blocked-ip-list")
    else:
        form = BlockedIPForm(instance=blocked_ip)
    
    return render(request, 'core/blocked_ip_form.html', {
        'form': form,
        'mode': 'edit',
        'blocked_ip': blocked_ip,
    })


@admin_required
@require_http_methods(["POST"])
def blocked_ip_delete(request, pk):
    """Delete a blocked IP address"""
    from .models import BlockedIP
    
    blocked_ip = get_object_or_404(BlockedIP, pk=pk)
    ip_address = blocked_ip.ip_address
    blocked_ip.delete()
    messages.success(request, f"IP {ip_address} has been removed from the block list.")
    return redirect("blocked-ip-list")


@admin_required
def blocked_domain_list(request):
    """List and manage blocked domains"""
    from .models import BlockedDomain
    from django.utils import timezone
    from datetime import timedelta
    
    query = request.GET.get("q", "").strip()
    blocked_domains = BlockedDomain.objects.all()
    
    if query:
        blocked_domains = blocked_domains.filter(
            Q(domain__icontains=query) |
            Q(reason__icontains=query)
        )
    
    paginator = Paginator(blocked_domains.order_by("-created_at"), 20)
    page_number = request.GET.get("page")
    page_obj = paginator.get_page(page_number)
    
    # Calculate statistics
    active_count = BlockedDomain.objects.filter(is_active=True).count()
    
    # Count domains added in the last 7 days
    week_ago = timezone.now() - timedelta(days=7)
    week_count = BlockedDomain.objects.filter(created_at__gte=week_ago).count()
    
    return render(request, 'core/blocked_domain_list.html', {
        'page_obj': page_obj,
        'query': query,
        'active_count': active_count,
        'week_count': week_count,
    })


@admin_required
@require_http_methods(["GET", "POST"])
def blocked_domain_create(request):
    """Add a new blocked domain"""
    from .models import BlockedDomain
    from .blocker_forms import BlockedDomainForm
    from .utils import add_to_hosts_file, flush_dns
    
    if request.method == "POST":
        form = BlockedDomainForm(request.POST)
        if form.is_valid():
            blocked_domain = form.save(commit=False)
            blocked_domain.created_by = request.user
            blocked_domain.save()
            
            # Also add to hosts file for actual blocking
            try:
                success, message = add_to_hosts_file(blocked_domain.domain)
                if success:
                    # Flush DNS to apply changes immediately
                    flush_dns()
                    messages.success(request, f"Domain {blocked_domain.domain} has been blocked and added to hosts file. {message}")
                else:
                    messages.warning(request, f"Domain {blocked_domain.domain} has been recorded in database, but hosts file update failed: {message}")
            except Exception as e:
                messages.warning(request, f"Domain {blocked_domain.domain} has been recorded in database, but hosts file update failed: {str(e)}")
            
            return redirect("blocked-domain-list")
    else:
        form = BlockedDomainForm()
    
    return render(request, 'core/blocked_domain_form.html', {
        'form': form,
        'mode': 'create',
    })


@admin_required
@require_http_methods(["GET", "POST"])
def blocked_domain_edit(request, pk):
    """Edit a blocked domain"""
    from .models import BlockedDomain
    from .blocker_forms import BlockedDomainForm
    
    blocked_domain = get_object_or_404(BlockedDomain, pk=pk)
    if request.method == "POST":
        form = BlockedDomainForm(request.POST, instance=blocked_domain)
        if form.is_valid():
            form.save()
            messages.success(request, f"Domain {blocked_domain.domain} has been updated.")
            return redirect("blocked-domain-list")
    else:
        form = BlockedDomainForm(instance=blocked_domain)
    
    return render(request, 'core/blocked_domain_form.html', {
        'form': form,
        'mode': 'edit',
        'blocked_domain': blocked_domain,
    })


@admin_required
@require_http_methods(["POST"])
def blocked_domain_delete(request, pk):
    """Delete a blocked domain"""
    from .models import BlockedDomain
    from .utils import remove_from_hosts_file, flush_dns
    
    blocked_domain = get_object_or_404(BlockedDomain, pk=pk)
    domain = blocked_domain.domain
    
    # Remove from database
    blocked_domain.delete()
    
    # Also remove from hosts file
    try:
        success, message = remove_from_hosts_file(domain)
        if success:
            # Flush DNS to apply changes immediately
            flush_dns()
            messages.success(request, f"Domain {domain} has been removed from block list and hosts file. {message}")
        else:
            messages.warning(request, f"Domain {domain} has been removed from database, but hosts file update failed: {message}")
    except Exception as e:
        messages.warning(request, f"Domain {domain} has been removed from database, but hosts file update failed: {str(e)}")
    
    return redirect("blocked-domain-list")


@admin_required
def blocked_attempts_list(request):
    """View blocked access attempts"""
    from .models import BlockedAttempt
    from django.utils import timezone
    from datetime import timedelta
    
    # Filters
    ip_filter = request.GET.get("ip", "").strip()
    domain_filter = request.GET.get("domain", "").strip()
    method_filter = request.GET.get("method", "").strip()
    
    attempts = BlockedAttempt.objects.all()
    
    if ip_filter:
        attempts = attempts.filter(ip_address__icontains=ip_filter)
    if domain_filter:
        attempts = attempts.filter(domain__icontains=domain_filter)
    if method_filter:
        attempts = attempts.filter(method__icontains=method_filter)
    
    paginator = Paginator(attempts.order_by("-timestamp"), 50)
    page_number = request.GET.get("page")
    page_obj = paginator.get_page(page_number)
    
    # Calculate statistics
    ip_blocks = BlockedAttempt.objects.filter(blocked_by_ip=True).count()
    domain_blocks = BlockedAttempt.objects.filter(blocked_by_ip=False).count()
    
    # Count attempts from last 24 hours
    last_24h = timezone.now() - timedelta(hours=24)
    recent_count = BlockedAttempt.objects.filter(timestamp__gte=last_24h).count()
    
    return render(request, 'core/blocked_attempts_list.html', {
        'page_obj': page_obj,
        'ip_filter': ip_filter,
        'domain_filter': domain_filter,
        'method_filter': method_filter,
        'ip_blocks': ip_blocks,
        'domain_blocks': domain_blocks,
        'recent_count': recent_count,
    })


@admin_required
@require_http_methods(["POST"])
def sync_blocked_domains(request):
    """Sync all blocked domains with hosts file"""
    from .utils import add_to_hosts_file, flush_dns
    from .models import BlockedDomain
    
    active_domains = BlockedDomain.objects.filter(is_active=True)
    added_count = 0
    failed_count = 0
    
    for domain_obj in active_domains:
        success, message = add_to_hosts_file(domain_obj.domain)
        if success:
            added_count += 1
        else:
            failed_count += 1
    
    # Flush DNS
    flush_success, flush_message = flush_dns()
    
    if failed_count == 0:
        messages.success(request, f"Successfully synced {added_count} domains with hosts file. DNS flushed.")
    else:
        messages.warning(request, f"Synced {added_count} domains, {failed_count} failed. May require administrator privileges.")
    
    return redirect("blocked-domain-list")


@admin_required
@require_http_methods(["POST"])
def clear_blocked_attempts(request):
    """Clear old blocked attempts (older than 30 days)"""
    from .models import BlockedAttempt
    from django.utils import timezone
    from datetime import timedelta
    
    cutoff_date = timezone.now() - timedelta(days=30)
    deleted_count = BlockedAttempt.objects.filter(timestamp__lt=cutoff_date).delete()[0]
    
    messages.success(request, f"Cleared {deleted_count} old blocked attempts.")
    return redirect("blocked-attempts-list")

