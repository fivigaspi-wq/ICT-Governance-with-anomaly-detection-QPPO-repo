from django.contrib import admin

from .models import AssetReport


@admin.register(AssetReport)
class AssetReportAdmin(admin.ModelAdmin):
    list_display = ('unit_name', 'division_office', 'section', 'submitted_by', 'status', 'computer_type', 'created_at')
    list_filter = ('status', 'computer_type', 'division_office', 'created_at')
    search_fields = ('unit_name', 'division_office', 'section', 'submitted_by__username', 'serial_number')
    ordering = ('-created_at',)
    readonly_fields = ('created_at', 'updated_at', 'reviewed_at')
