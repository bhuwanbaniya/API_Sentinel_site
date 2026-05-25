from django.urls import path
from django.contrib.auth import views as auth_views
from . import views

urlpatterns = [
    # Auth
    path('accounts/login/', views.custom_login_view, name='login'),
    path('accounts/logout/', auth_views.LogoutView.as_view(next_page='login'), name='logout'),
    path('accounts/register/', views.register_view, name='register'),
    path('accounts/enable-2fa/', views.enable_2fa, name='enable_2fa'),
    path('accounts/verify-2fa/', views.verify_2fa, name='verify_2fa'),

    # Password Reset
    path('accounts/password-reset/', auth_views.PasswordResetView.as_view(template_name='registration/password_reset_form.html'), name='password_reset'),
    path('accounts/password-reset/done/', auth_views.PasswordResetDoneView.as_view(template_name='registration/password_reset_done.html'), name='password_reset_done'),
    path('accounts/password-reset-confirm/<uidb64>/<token>/', auth_views.PasswordResetConfirmView.as_view(template_name='registration/password_reset_confirm.html'), name='password_reset_confirm'),
    path('accounts/password-reset-complete/', auth_views.PasswordResetCompleteView.as_view(template_name='registration/password_reset_complete.html'), name='password_reset_complete'),

    # App
    path('', views.dashboard, name='dashboard'),
    path('guide/', views.user_guide_view, name='user_guide'),
    path('settings/', views.profile_settings_view, name='settings'),
    path('api/test-webhook/', views.test_webhook_api, name='test_webhook_api'),
    path('scan/', views.scan_view, name='new_scan'),
    path('history/', views.history_view, name='scan_history'),
    path('history/<int:report_id>/', views.report_detail_view, name='report_detail'),
    path('history/<int:report_id>/investigate/<slug:finding_slug>/', views.investigate_view, name='investigate'),
    path('history/<int:report_id>/rescan/', views.rescan_view, name='rescan'),
    path('history/delete/<int:report_id>/', views.delete_report_view, name='delete_report'),
    path('history/bulk-delete/', views.bulk_delete_reports_view, name='bulk_delete_reports'),
    path('history/<int:report_id>/pdf/', views.download_report_pdf, name='download_pdf'),
    path('history/<int:report_id>/executive/', views.export_executive_report, name='export_executive'),
    path('history/<int:report_id>/sarif/', views.download_sarif, name='download_sarif'),
    path('scan/progress/<int:report_id>/', views.scan_progress_view, name='scan_progress'),
    path('api/scan-status/<int:report_id>/', views.scan_status_api, name='scan_status_api'),
    path('scan/stop/<int:report_id>/', views.stop_scan_view, name='stop_scan'),
    path('history/toggle_schedule/<int:report_id>/', views.toggle_schedule_api, name='toggle_schedule'),
    path('threat-map/', views.threat_map_view, name='threat_map'),
    path('threat-intel/', views.threat_intel_view, name='threat_intel'),
    path('threat-stream/', views.threat_stream_view, name='threat_stream'),
    path('threat-stream/snapshot/', views.threat_stream_snapshot, name='threat_stream_snapshot'),
    path('api/notifications/', views.notifications_api, name='notifications_api'),
    path('topology/', views.topology_view, name='topology'),
    path('api/oast/catch/<str:token>/', views.oast_catch_view, name='oast_catch'),
]
