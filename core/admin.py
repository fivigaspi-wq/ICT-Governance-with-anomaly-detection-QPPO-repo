from django.contrib import admin

from .models import User, BlockedIP, BlockedDomain, BlockedAttempt


class UserAdmin(admin.ModelAdmin):
    pass


class BlockedIPAdmin(admin.ModelAdmin):
    list_display = ['ip_address', 'reason', 'is_active', 'created_at', 'created_by']
    list_filter = ['is_active', 'created_at']
    search_fields = ['ip_address', 'reason']
    readonly_fields = ['created_at', 'created_by']
    ordering = ['-created_at']
    
    def save_model(self, request, obj, form, change):
        if not change:  # Only set created_by on creation
            obj.created_by = request.user
        super().save_model(request, obj, form, change)


class BlockedDomainAdmin(admin.ModelAdmin):
    list_display = ['domain', 'reason', 'is_active', 'created_at', 'created_by']
    list_filter = ['is_active', 'created_at']
    search_fields = ['domain', 'reason']
    readonly_fields = ['created_at', 'created_by']
    ordering = ['-created_at']
    
    def save_model(self, request, obj, form, change):
        if not change:  # Only set created_by on creation
            obj.created_by = request.user
        super().save_model(request, obj, form, change)


class BlockedAttemptAdmin(admin.ModelAdmin):
    list_display = ['timestamp', 'ip_address', 'domain', 'path', 'method', 'blocked_by_ip']
    list_filter = ['blocked_by_ip', 'method', 'timestamp']
    search_fields = ['ip_address', 'domain', 'path']
    readonly_fields = ['timestamp', 'ip_address', 'domain', 'user_agent', 'path', 'method', 'blocked_by_ip', 'referer']
    ordering = ['-timestamp']
    
    def has_add_permission(self, request):
        # Don't allow manual creation of blocked attempts
        return False
    
    def has_change_permission(self, request, obj=None):
        # Don't allow editing of blocked attempts
        return False


admin.site.register(User, UserAdmin)
admin.site.register(BlockedIP, BlockedIPAdmin)
admin.site.register(BlockedDomain, BlockedDomainAdmin)
admin.site.register(BlockedAttempt, BlockedAttemptAdmin)
