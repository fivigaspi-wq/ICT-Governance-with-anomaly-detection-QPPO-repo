from django.utils import timezone
from django.http import HttpResponseForbidden
from django.contrib.auth import get_user_model
import ipaddress


class OnlineUserMiddleware:
    """
    Middleware that tracks online status and last_seen for authenticated users.
    Should be placed after AuthenticationMiddleware in MIDDLEWARE.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            now = timezone.now()
            user.last_seen = now
            if not user.is_online:
                user.is_online = True
            user.save(update_fields=["last_seen", "is_online"])

        response = self.get_response(request)
        return response


class IPDomainBlockerMiddleware:
    """
    Middleware to block requests from blocked IP addresses and domains.
    Should be placed after AuthenticationMiddleware but before other middleware.
    """

    def __init__(self, get_response):
        self.get_response = get_response
        # Cache blocked items for performance
        self._blocked_ips_cache = set()
        self._blocked_domains_cache = set()
        self._cache_timestamp = None
        self._cache_duration = 300  # 5 minutes cache

    def _get_client_ip(self, request):
        """Extract the real client IP address from request"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0].strip()
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip

    def _is_valid_ip(self, ip_str):
        """Check if the IP address is valid"""
        try:
            ipaddress.ip_address(ip_str)
            return True
        except ValueError:
            return False

    def _refresh_cache(self):
        """Refresh the blocked IPs and domains cache"""
        from .models import BlockedIP, BlockedDomain
        
        current_time = timezone.now()
        if (self._cache_timestamp is None or 
            (current_time - self._cache_timestamp).total_seconds() > self._cache_duration):
            
            # Refresh blocked IPs
            self._blocked_ips_cache = set(
                BlockedIP.objects.filter(is_active=True).values_list('ip_address', flat=True)
            )
            
            # Refresh blocked domains
            self._blocked_domains_cache = set(
                BlockedDomain.objects.filter(is_active=True).values_list('domain', flat=True)
            )
            
            self._cache_timestamp = current_time

    def _is_ip_blocked(self, ip_address):
        """Check if IP address is blocked"""
        if not ip_address or not self._is_valid_ip(ip_address):
            return False
        return ip_address in self._blocked_ips_cache

    def _is_domain_blocked(self, request):
        """Check if request domain or referer domain is blocked"""
        # Check Host header
        host = request.META.get('HTTP_HOST', '')
        if host in self._blocked_domains_cache:
            return host
        
        # Check Referer header
        referer = request.META.get('HTTP_REFERER', '')
        if referer:
            try:
                from urllib.parse import urlparse
                parsed_referer = urlparse(referer)
                referer_domain = parsed_referer.netloc
                # Remove port if present
                if ':' in referer_domain:
                    referer_domain = referer_domain.split(':')[0]
                
                if referer_domain in self._blocked_domains_cache:
                    return referer_domain
            except Exception:
                pass
        
        return None

    def _log_blocked_attempt(self, request, ip_address, blocked_domain=None, blocked_by_ip=True):
        """Log the blocked attempt for monitoring"""
        from .models import BlockedAttempt
        
        try:
            BlockedAttempt.objects.create(
                ip_address=ip_address,
                domain=blocked_domain or '',
                user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],  # Limit length
                path=request.path,
                method=request.method,
                blocked_by_ip=blocked_by_ip,
                referer=request.META.get('HTTP_REFERER', '')
            )
        except Exception:
            # Don't let logging errors break the blocking
            pass

    def __call__(self, request):
        # Refresh cache if needed
        self._refresh_cache()
        
        # Get client IP
        client_ip = self._get_client_ip(request)
        
        # Check if user is admin (admins are exempt from blocking)
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated and getattr(user, "role", None) == "admin":
            return self.get_response(request)
        
        # Check IP blocking
        if self._is_ip_blocked(client_ip):
            self._log_blocked_attempt(request, client_ip, blocked_by_ip=True)
            return HttpResponseForbidden(
                "<h1>403 Forbidden</h1><p>Your IP address has been blocked.</p>"
            )
        
        # Check domain blocking
        blocked_domain = self._is_domain_blocked(request)
        if blocked_domain:
            self._log_blocked_attempt(request, client_ip, blocked_domain, blocked_by_ip=False)
            return HttpResponseForbidden(
                "<h1>403 Forbidden</h1><p>Access from this domain has been blocked.</p>"
            )
        
        # If not blocked, continue with request
        response = self.get_response(request)
        return response

