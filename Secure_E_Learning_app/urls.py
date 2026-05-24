from django.urls import path
from . import views

urlpatterns = [
    # Home and Authentication
    path('', views.home, name='home'),
    path('student/register/', views.student_register, name='student_register'),
    path('trainer/register/', views.trainer_register, name='trainer_register'),
    path('login/', views.user_login, name='login'),
    path('logout/', views.user_logout, name='logout'),

    # Student URLs
    path('student/dashboard/', views.student_dashboard, name='student_dashboard'),
    path('student/enroll/<int:course_id>/', views.student_enroll_course, name='student_enroll_course'),
    path('student/payment/<int:enrollment_id>/', views.student_make_payment, name='student_make_payment'),
    path('student/courses/', views.student_view_courses, name='student_view_courses'),
    path('student/course/<int:course_id>/', views.student_course_detail, name='student_course_detail'),
    path('student/assignments/', views.student_view_assignments, name='student_view_assignments'),
    path('student/submit/<int:assignment_id>/', views.student_submit_assignment, name='student_submit_assignment'),
    path('student/feedback/', views.student_give_feedback, name='student_give_feedback'),
    path('student/progress/', views.student_track_progress, name='student_track_progress'),

    # Trainer URLs
    path('trainer/dashboard/', views.trainer_dashboard, name='trainer_dashboard'),
    path('trainer/students/', views.trainer_view_students, name='trainer_view_students'),
    path('trainer/assignment/create/', views.trainer_create_assignment, name='trainer_create_assignment'),
    path('trainer/assignments/', views.trainer_manage_assignments, name='trainer_manage_assignments'),
    path('trainer/submissions/<int:assignment_id>/', views.trainer_view_submissions, name='trainer_view_submissions'),
    path('trainer/grade/<int:submission_id>/', views.trainer_grade_submission, name='trainer_grade_submission'),
    path('trainer/attendance/', views.trainer_mark_attendance, name='trainer_mark_attendance'),
    path('trainer/progress/<int:enrollment_id>/', views.trainer_update_progress, name='trainer_update_progress'),
    path('trainer/performance/', views.trainer_class_performance, name='trainer_class_performance'),

    # Manager URLs
    path('manager/dashboard/', views.manager_dashboard, name='manager_dashboard'),
    path('manager/course/add/', views.manager_add_course, name='manager_add_course'),
    path('manager/courses/', views.manager_manage_courses, name='manager_manage_courses'),
    path('manager/allot-trainer/<int:course_id>/', views.manager_allot_trainer, name='manager_allot_trainer'),
    path('manager/feedbacks/', views.manager_view_feedbacks, name='manager_view_feedbacks'),
    path('manager/progress/', views.manager_analyse_progress, name='manager_analyse_progress'),
    path('manager/payments/', views.manager_view_payments, name='manager_view_payments'),
    path('manager/payment/update/<int:payment_id>/', views.manager_update_payment, name='manager_update_payment'),
    path('manager/audit-logs/', views.manager_view_audit_logs, name='manager_audit_logs'),
    path('manager/users/', views.manager_user_management, name='manager_user_management'),
    path('manager/user/toggle/<int:user_id>/', views.manager_toggle_user, name='manager_toggle_user'),
    path('manager/reports/', views.manager_generate_reports, name='manager_generate_reports'),

    # System Testing Page
    path('system-testing/', views.system_testing_page, name='system_testing'),

    # Screenshot Guide & Demo Helpers (Phase 3)
    path('screenshot-guide/', views.screenshot_guide, name='screenshot_guide'),
    path('screenshot/demo/xss/', views.screenshot_demo_xss, name='screenshot_demo_xss'),
    path('screenshot/demo/dup-email/', views.screenshot_demo_dup_email, name='screenshot_demo_dup_email'),
    path('screenshot/demo/payment/', views.screenshot_demo_payment, name='screenshot_demo_payment'),
    path('screenshot/demo/idor/', views.screenshot_demo_idor, name='screenshot_demo_idor'),
    path('screenshot/demo/audit-log/', views.screenshot_demo_audit_log, name='screenshot_demo_audit_log'),
    path('screenshot/security-settings/', views.screenshot_security_settings, name='screenshot_security_settings'),
    path('screenshot/test-results/', views.screenshot_test_results, name='screenshot_test_results'),
]
