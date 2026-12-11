<?php
/**
 * Plugin Name: Compass Title19 Document Portal
 * Description: Secure client document upload, CEO review, approval/disapproval workflow, and notification portal for Compass Title19 Consultants LLC.
 * Version: 1.1.0
 * Author: Compass Title19 Consultants LLC
 */

if (!defined('ABSPATH')) {
    exit;
}

define('CMC_PORTAL_VERSION', '1.1.0');
define('CMC_PORTAL_CEO_EMAIL', 'medicaidhelp@cmctitle19.com');
define('CMC_PORTAL_MAX_SIZE', 10 * 1024 * 1024); // 10MB

class CMC_Document_Portal {

    private static $instance = null;

    public static function get_instance() {
        if (null === self::$instance) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    private function __construct() {
        register_activation_hook(__FILE__, array($this, 'activate'));

        add_action('init', array($this, 'maybe_create_tables'));
        add_action('init', array($this, 'handle_file_stream'));
        add_action('init', array($this, 'handle_email_verification'));
        add_filter('show_admin_bar', array($this, 'hide_admin_bar_for_non_admins'));
        add_action('admin_init', array($this, 'restrict_wp_admin_for_non_admins'));
        add_shortcode('cmc_document_portal', array($this, 'render_portal_shortcode'));

        // Auth AJAX
        add_action('wp_ajax_nopriv_cmc_portal_register', array($this, 'ajax_register'));
        add_action('wp_ajax_nopriv_cmc_portal_login', array($this, 'ajax_login'));
        add_action('wp_ajax_nopriv_cmc_portal_forgot', array($this, 'ajax_forgot_password'));
        add_action('wp_ajax_cmc_portal_resend_verify', array($this, 'ajax_resend_verify'));
        add_action('wp_ajax_cmc_portal_logout', array($this, 'ajax_logout'));

        // CEO Review & Delete AJAX
        add_action('wp_ajax_cmc_portal_upload', array($this, 'ajax_upload'));
        add_action('wp_ajax_cmc_portal_get_data', array($this, 'ajax_get_data'));
        add_action('wp_ajax_cmc_portal_mark_seen', array($this, 'ajax_mark_seen'));
        add_action('wp_ajax_cmc_portal_review', array($this, 'ajax_review'));
        add_action('wp_ajax_cmc_portal_delete_doc', array($this, 'ajax_delete_doc'));
        add_action('wp_ajax_cmc_portal_delete_user', array($this, 'ajax_delete_user'));
        add_action('wp_ajax_cmc_portal_mark_notif_read', array($this, 'ajax_mark_notif_read'));
    }

    public function hide_admin_bar_for_non_admins($show) {
        return current_user_can('manage_options') ? $show : false;
    }

    public function restrict_wp_admin_for_non_admins() {
        if (!current_user_can('manage_options') && !wp_doing_ajax()) {
            wp_safe_redirect(home_url('/client-portal/'));
            exit;
        }
    }

    public function activate() {
        $this->create_tables();
        $this->protect_upload_dir();
        if (!get_role('cmc_portal_user')) {
            add_role('cmc_portal_user', 'Portal Client', array('read' => true));
        }
        if (!get_role('cmc_ceo')) {
            add_role('cmc_ceo', 'Portal CEO Reviewer', array('read' => true, 'cmc_ceo_reviewer' => true));
        }
        $admin = get_role('administrator');
        if ($admin && !$admin->has_cap('cmc_ceo_reviewer')) {
            $admin->add_cap('cmc_ceo_reviewer');
        }
    }

    public function maybe_create_tables() {
        if (get_option('cmc_portal_db_version') !== '1.3.0') {
            $this->create_tables();
            $this->protect_upload_dir();
            if (!get_role('cmc_portal_user')) {
                add_role('cmc_portal_user', 'Portal Client', array('read' => true));
            }
            if (!get_role('cmc_ceo')) {
                add_role('cmc_ceo', 'Portal CEO Reviewer', array('read' => true, 'cmc_ceo_reviewer' => true));
            }
            update_option('cmc_portal_db_version', '1.3.0');
        }
    }

    private function create_tables() {
        global $wpdb;
        $charset_collate = $wpdb->get_charset_collate();

        $docs_table = $wpdb->prefix . 'cmc_portal_documents';
        $notifs_table = $wpdb->prefix . 'cmc_portal_notifications';
        $audit_table = $wpdb->prefix . 'cmc_portal_audit_log';

        require_once(ABSPATH . 'wp-admin/includes/upgrade.php');

        $sql_docs = "CREATE TABLE $docs_table (
            id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            user_id BIGINT(20) UNSIGNED NOT NULL,
            title VARCHAR(255) NOT NULL,
            purpose TEXT NOT NULL,
            file_name VARCHAR(255) NOT NULL,
            file_path VARCHAR(500) NOT NULL,
            mime_type VARCHAR(100) NOT NULL,
            file_size BIGINT(20) UNSIGNED NOT NULL DEFAULT 0,
            files_json LONGTEXT NULL,
            status VARCHAR(30) NOT NULL DEFAULT 'pending',
            ceo_note TEXT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            seen_at DATETIME NULL,
            reviewed_at DATETIME NULL,
            PRIMARY KEY (id),
            KEY user_id (user_id),
            KEY status (status)
        ) $charset_collate;";

        $sql_notifs = "CREATE TABLE $notifs_table (
            id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            user_id BIGINT(20) UNSIGNED NOT NULL,
            document_id BIGINT(20) UNSIGNED NOT NULL,
            message TEXT NOT NULL,
            is_read TINYINT(1) NOT NULL DEFAULT 0,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY user_id (user_id),
            KEY is_read (is_read)
        ) $charset_collate;";

        $sql_audit = "CREATE TABLE $audit_table (
            id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            user_id BIGINT(20) UNSIGNED NOT NULL DEFAULT 0,
            document_id BIGINT(20) UNSIGNED NOT NULL DEFAULT 0,
            action VARCHAR(50) NOT NULL,
            ip_address VARCHAR(64) NOT NULL DEFAULT '',
            details TEXT NULL,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY user_id (user_id),
            KEY action (action)
        ) $charset_collate;";

        dbDelta($sql_docs);
        dbDelta($sql_notifs);
        dbDelta($sql_audit);
    }

    private function get_client_ip() {
        return sanitize_text_field($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    }

    private function check_rate_limit($action_key, $max_attempts = 5) {
        $key = 'cmc_rl_' . md5($action_key . '_' . $this->get_client_ip());
        $attempts = intval(get_transient($key));
        return $attempts < $max_attempts;
    }

    private function record_rate_limit_hit($action_key, $window_seconds = 900) {
        $key = 'cmc_rl_' . md5($action_key . '_' . $this->get_client_ip());
        $attempts = intval(get_transient($key));
        set_transient($key, $attempts + 1, $window_seconds);
    }

    private function log_audit($action, $doc_id = 0, $details = '', $user_id = null) {
        global $wpdb;
        if ($user_id === null) $user_id = get_current_user_id();
        $wpdb->insert(
            $wpdb->prefix . 'cmc_portal_audit_log',
            array(
                'user_id'     => intval($user_id),
                'document_id' => intval($doc_id),
                'action'      => sanitize_text_field($action),
                'ip_address'  => $this->get_client_ip(),
                'details'     => sanitize_text_field($details),
                'created_at'  => current_time('mysql'),
            ),
            array('%d', '%d', '%s', '%s', '%s', '%s')
        );
    }

    private function get_upload_dir() {
        $above_root = trailingslashit(dirname(ABSPATH)) . 'cmc-portal-docs';
        if (is_dir($above_root) && is_writable($above_root)) {
            return $above_root;
        }
        if (is_writable(dirname(ABSPATH)) && @wp_mkdir_p($above_root)) {
            return $above_root;
        }
        $upload = wp_upload_dir();
        return trailingslashit($upload['basedir']) . 'cmc-portal-docs';
    }

    private function protect_upload_dir() {
        $dir = $this->get_upload_dir();
        if (!file_exists($dir)) {
            wp_mkdir_p($dir);
        }
        $htaccess = trailingslashit($dir) . '.htaccess';
        if (!file_exists($htaccess)) {
            file_put_contents($htaccess, "Order deny,allow\nDeny from all\n");
        }
        $index = trailingslashit($dir) . 'index.php';
        if (!file_exists($index)) {
            file_put_contents($index, "<?php // Silence is golden.\n");
        }
    }

    private function normalize_phone($phone) {
        return preg_replace('/[^0-9]/', '', $phone);
    }

    private function is_ceo($user_id = null) {
        if (!$user_id) {
            $user_id = get_current_user_id();
        }
        if (!$user_id) return false;
        if (user_can($user_id, 'manage_options') || user_can($user_id, 'cmc_ceo_reviewer')) return true;
        $user = get_userdata($user_id);
        return ($user && strtolower($user->user_email) === strtolower(CMC_PORTAL_CEO_EMAIL));
    }

    public function ajax_register() {
        check_ajax_referer('cmc_portal_nonce', 'nonce');

        if (!$this->check_rate_limit('register', 5)) {
            wp_send_json_error(array('message' => 'Too many registration attempts. Please try again in 15 minutes.'));
        }

        $name     = sanitize_text_field($_POST['name'] ?? '');
        $email    = sanitize_email($_POST['email'] ?? '');
        $phone    = sanitize_text_field($_POST['phone'] ?? '');
        $password = $_POST['password'] ?? '';

        if (empty($name) || empty($email) || empty($phone) || empty($password)) {
            wp_send_json_error(array('message' => 'All fields are required.'));
        }
        if (strlen($password) < 8 || !preg_match('/[A-Za-z]/', $password) || !preg_match('/[0-9]/', $password)) {
            wp_send_json_error(array('message' => 'Password must be at least 8 characters and include both letters and numbers.'));
        }
        if (!is_email($email)) {
            wp_send_json_error(array('message' => 'Please enter a valid email address.'));
        }
        if (email_exists($email)) {
            wp_send_json_error(array('message' => 'An account with this email already exists. Please sign in.'));
        }

        $norm_phone = $this->normalize_phone($phone);
        if (strlen($norm_phone) < 7) {
            wp_send_json_error(array('message' => 'Please enter a valid phone number.'));
        }

        $existing_phone = get_users(array(
            'meta_key'   => 'cmc_portal_phone_norm',
            'meta_value' => $norm_phone,
            'number'     => 1,
            'fields'     => 'ID',
        ));
        if (!empty($existing_phone)) {
            wp_send_json_error(array('message' => 'An account with this phone number already exists. Please sign in.'));
        }

        $username = sanitize_user(current(explode('@', $email)), true);
        if (username_exists($username)) {
            $username .= '_' . wp_rand(100, 9999);
        }

        $user_id = wp_create_user($username, $password, $email);
        if (is_wp_error($user_id)) {
            wp_send_json_error(array('message' => $user_id->get_error_message()));
        }

        wp_update_user(array(
            'ID'           => $user_id,
            'display_name' => $name,
            'first_name'   => $name,
            'role'         => 'cmc_portal_user',
        ));
        update_user_meta($user_id, 'cmc_portal_phone', $phone);
        update_user_meta($user_id, 'cmc_portal_phone_norm', $norm_phone);

        // Email verification token
        $verify_token = wp_generate_password(32, false);
        update_user_meta($user_id, 'cmc_portal_email_verified', '0');
        update_user_meta($user_id, 'cmc_portal_verify_token', $verify_token);
        $this->send_verification_email($user_id, $email, $name, $verify_token);

        // Auto-login
        wp_set_current_user($user_id);
        wp_set_auth_cookie($user_id, true);
        $this->log_audit('register', 0, 'New portal user registered (pending email verification)', $user_id);

        wp_send_json_success(array('message' => 'Registration successful! Please check your email to verify your account.'));
    }

    public function ajax_login() {
        check_ajax_referer('cmc_portal_nonce', 'nonce');

        if (!$this->check_rate_limit('login', 5)) {
            wp_send_json_error(array('message' => 'Too many failed login attempts. Please try again in 15 minutes.'));
        }

        $identifier = sanitize_text_field($_POST['identifier'] ?? '');
        $password   = $_POST['password'] ?? '';

        if (empty($identifier) || empty($password)) {
            wp_send_json_error(array('message' => 'Please enter your email or phone number and password.'));
        }

        $user = null;
        if (is_email($identifier)) {
            $user = get_user_by('email', $identifier);
        } else {
            $norm_phone = $this->normalize_phone($identifier);
            if (!empty($norm_phone)) {
                $users = get_users(array(
                    'meta_key'   => 'cmc_portal_phone_norm',
                    'meta_value' => $norm_phone,
                    'number'     => 1,
                ));
                if (!empty($users)) {
                    $user = $users[0];
                }
            }
            if (!$user) {
                $user = get_user_by('login', $identifier);
            }
        }

        if (!$user || !wp_check_password($password, $user->data->user_pass, $user->ID)) {
            $this->record_rate_limit_hit('login', 900);
            $this->log_audit('login_failed', 0, 'Failed login attempt for: ' . $identifier, 0);
            wp_send_json_error(array('message' => 'Invalid email/phone or password.'));
        }

        wp_set_current_user($user->ID);
        wp_set_auth_cookie($user->ID, true);
        $this->log_audit('login', 0, 'User signed in', $user->ID);

        wp_send_json_success(array('message' => 'Signed in! Loading your portal...'));
    }

    public function ajax_forgot_password() {
        check_ajax_referer('cmc_portal_nonce', 'nonce');
        if (!$this->check_rate_limit('forgot', 3)) {
            wp_send_json_error(array('message' => 'Too many reset requests. Please try again in 15 minutes.'));
        }
        $email = sanitize_email($_POST['email'] ?? '');
        if (empty($email) || !is_email($email)) {
            wp_send_json_error(array('message' => 'Please enter a valid email address.'));
        }
        $this->record_rate_limit_hit('forgot', 900);
        $user = get_user_by('email', $email);
        if ($user) {
            retrieve_password($user->user_login);
            $this->log_audit('password_reset_requested', 0, 'Password reset email sent', $user->ID);
        }
        wp_send_json_success(array('message' => 'If an account exists for that email, a password reset link has been sent.'));
    }

    public function ajax_logout() {
        check_ajax_referer('cmc_portal_nonce', 'nonce');
        wp_logout();
        wp_send_json_success(array('message' => 'Logged out.'));
    }

    private function send_verification_email($user_id, $email, $name, $token) {
        $verify_url = add_query_arg(array(
            'cmc_verify_email' => $token,
            'uid'              => $user_id,
        ), home_url('/client-portal/'));

        $body_html = $this->build_email_html(
            'Verify Your Email Address',
            '<p>Hello ' . esc_html($name) . ',</p>'
            . '<p>Thank you for registering for the Compass Title19 Client Portal. Please verify your email address to enable document uploads.</p>',
            'Verify Email Address',
            $verify_url
        );
        $this->send_portal_email($email, 'Verify Your Email - Compass Title19', $body_html);
    }

    public function handle_email_verification() {
        if (empty($_GET['cmc_verify_email']) || empty($_GET['uid'])) return;

        $uid   = intval($_GET['uid']);
        $token = sanitize_text_field($_GET['cmc_verify_email']);
        $saved = get_user_meta($uid, 'cmc_portal_verify_token', true);

        if ($saved && hash_equals($saved, $token)) {
            update_user_meta($uid, 'cmc_portal_email_verified', '1');
            delete_user_meta($uid, 'cmc_portal_verify_token');
            $this->log_audit('email_verified', 0, 'User verified email address', $uid);
            wp_safe_redirect(add_query_arg('verified', '1', home_url('/client-portal/')));
            exit;
        }
        wp_safe_redirect(add_query_arg('verified', '0', home_url('/client-portal/')));
        exit;
    }

    public function ajax_resend_verify() {
        check_ajax_referer('cmc_portal_nonce', 'nonce');
        if (!is_user_logged_in()) wp_send_json_error(array('message' => 'Please sign in first.'));
        if (!$this->check_rate_limit('resend_verify', 3)) {
            wp_send_json_error(array('message' => 'Too many requests. Please wait 15 minutes.'));
        }
        $this->record_rate_limit_hit('resend_verify', 900);
        $user = wp_get_current_user();
        $token = wp_generate_password(32, false);
        update_user_meta($user->ID, 'cmc_portal_verify_token', $token);
        $this->send_verification_email($user->ID, $user->user_email, $user->display_name, $token);
        wp_send_json_success(array('message' => 'Verification email sent! Please check your inbox.'));
    }

    public function ajax_upload() {
        check_ajax_referer('cmc_portal_nonce', 'nonce');
        if (!is_user_logged_in()) {
            wp_send_json_error(array('message' => 'Please sign in first.'));
        }
        if (!$this->is_ceo() && get_user_meta(get_current_user_id(), 'cmc_portal_email_verified', true) === '0') {
            wp_send_json_error(array('message' => 'Please verify your email address before uploading documents.'));
        }

        $title   = sanitize_text_field($_POST['title'] ?? '');
        $purpose = sanitize_textarea_field($_POST['purpose'] ?? '');

        if (empty($title) || empty($purpose)) {
            wp_send_json_error(array('message' => 'Document title and purpose/reason are required.'));
        }
        if (empty($_FILES['document']) || empty($_FILES['document']['name'])) {
            wp_send_json_error(array('message' => 'Please select at least one file to upload.'));
        }

        // Normalize single or multi-file $_FILES['document']
        $files_raw = $_FILES['document'];
        $files = array();
        if (is_array($files_raw['name'])) {
            $count = count($files_raw['name']);
            for ($i = 0; $i < $count; $i++) {
                if ($files_raw['error'][$i] === UPLOAD_ERR_NO_FILE) continue;
                $files[] = array(
                    'name'     => $files_raw['name'][$i],
                    'type'     => $files_raw['type'][$i],
                    'tmp_name' => $files_raw['tmp_name'][$i],
                    'error'    => $files_raw['error'][$i],
                    'size'     => $files_raw['size'][$i],
                );
            }
        } else {
            if ($files_raw['error'] !== UPLOAD_ERR_NO_FILE) {
                $files[] = $files_raw;
            }
        }

        if (empty($files)) {
            wp_send_json_error(array('message' => 'Please select at least one valid file to upload.'));
        }

        $allowed_exts = array('pdf', 'doc', 'docx', 'jpg', 'jpeg', 'png');
        $this->protect_upload_dir();
        $dir = $this->get_upload_dir();
        $user_id = get_current_user_id();
        global $wpdb;
        $table = $wpdb->prefix . 'cmc_portal_documents';
        $attachments = array();

        foreach ($files as $file) {
            if ($file['error'] !== UPLOAD_ERR_OK) {
                wp_send_json_error(array('message' => 'Upload error for file: ' . sanitize_file_name($file['name'])));
            }
            if ($file['size'] > CMC_PORTAL_MAX_SIZE) {
                wp_send_json_error(array('message' => sanitize_file_name($file['name']) . ' exceeds the 10MB maximum limit.'));
            }

            $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
            if (!in_array($ext, $allowed_exts, true)) {
                wp_send_json_error(array('message' => sanitize_file_name($file['name']) . ' is not an allowed type (PDF, DOC, DOCX, JPG, PNG).'));
            }

            $checked = wp_check_filetype_and_ext($file['tmp_name'], $file['name']);
            if (empty($checked['ext']) || !in_array(strtolower($checked['ext']), $allowed_exts, true)) {
                wp_send_json_error(array('message' => sanitize_file_name($file['name']) . ' content does not match an allowed type.'));
            }
            $detected_mime = $checked['type'];
            if (function_exists('finfo_open')) {
                $finfo = finfo_open(FILEINFO_MIME_TYPE);
                if ($finfo) {
                    $finfo_mime = finfo_file($finfo, $file['tmp_name']);
                    finfo_close($finfo);
                    if ($finfo_mime) $detected_mime = $finfo_mime;
                }
            }

            $disk_name = wp_generate_uuid4() . '.' . $ext;
            $dest = trailingslashit($dir) . $disk_name;

            if (!move_uploaded_file($file['tmp_name'], $dest)) {
                wp_send_json_error(array('message' => 'Failed to save uploaded file: ' . sanitize_file_name($file['name'])));
            }

            $attachments[] = array(
                'file_name' => sanitize_file_name($file['name']),
                'file_path' => $disk_name,
                'mime_type' => sanitize_mime_type($detected_mime),
                'file_size' => intval($file['size']),
            );
        }

        $first = $attachments[0];
        $inserted = $wpdb->insert(
            $table,
            array(
                'user_id'    => $user_id,
                'title'      => $title,
                'purpose'    => $purpose,
                'file_name'  => $first['file_name'],
                'file_path'  => $first['file_path'],
                'mime_type'  => $first['mime_type'],
                'file_size'  => $first['file_size'],
                'files_json' => wp_json_encode($attachments),
                'status'     => 'pending',
                'created_at' => current_time('mysql'),
            ),
            array('%d', '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s')
        );
        if ($inserted === false) {
            foreach ($attachments as $att) {
                @unlink(trailingslashit($dir) . $att['file_path']);
            }
            wp_send_json_error(array('message' => 'Could not save document record: ' . ($wpdb->last_error ?: 'Database error')));
        }
        $new_doc_id = $wpdb->insert_id;
        $this->log_audit('upload', $new_doc_id, 'Uploaded ' . count($attachments) . ' file(s)', $user_id);

        // Minimal-PII notification to CEO
        $subject = 'New Client Document Ready for Review';
        $body_html = $this->build_email_html(
            'New Document Uploaded',
            '<p>A client has uploaded a new document submission (' . count($attachments) . ' file(s)) to the Compass Title19 Client Portal.</p>'
            . '<p>For privacy and security, please sign in to the portal to view, download, and review the submission.</p>',
            'Sign In to Review',
            home_url('/client-portal/')
        );

        $this->send_portal_email(CMC_PORTAL_CEO_EMAIL, $subject, $body_html);

        wp_send_json_success(array('message' => 'Document uploaded successfully (' . count($attachments) . ' file(s))! Reloading...'));
    }

    public function ajax_get_data() {
        check_ajax_referer('cmc_portal_nonce', 'nonce');
        if (!is_user_logged_in()) {
            wp_send_json_error(array('message' => 'Unauthorized'));
        }

        global $wpdb;
        $docs_table   = $wpdb->prefix . 'cmc_portal_documents';
        $notifs_table = $wpdb->prefix . 'cmc_portal_notifications';
        $user_id      = get_current_user_id();
        $is_ceo       = $this->is_ceo($user_id);

        if ($is_ceo) {
            $docs = $wpdb->get_results("SELECT * FROM $docs_table ORDER BY created_at DESC");
            foreach ($docs as &$doc) {
                $u = get_userdata($doc->user_id);
                $doc->user_name  = $u ? $u->display_name : 'Unknown';
                $doc->user_email = $u ? $u->user_email : '';
                $doc->user_phone = get_user_meta($doc->user_id, 'cmc_portal_phone', true);
                $doc->files      = $this->build_doc_file_urls($doc);
                $doc->view_url   = $doc->files[0]['view_url'];
                $doc->download_url = $doc->files[0]['download_url'];
            }
            $notifs = array();
            $raw_users = get_users(array('role' => 'cmc_portal_user', 'orderby' => 'registered', 'order' => 'DESC'));
            $users_list = array();
            foreach ($raw_users as $ru) {
                $doc_count = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM $docs_table WHERE user_id = %d", $ru->ID));
                $users_list[] = array(
                    'id'         => $ru->ID,
                    'name'       => $ru->display_name,
                    'email'      => $ru->user_email,
                    'phone'      => get_user_meta($ru->ID, 'cmc_portal_phone', true),
                    'registered' => $ru->user_registered,
                    'doc_count'  => intval($doc_count),
                );
            }
        } else {
            $docs = $wpdb->get_results($wpdb->prepare("SELECT * FROM $docs_table WHERE user_id = %d ORDER BY created_at DESC", $user_id));
            foreach ($docs as &$doc) {
                $doc->files        = $this->build_doc_file_urls($doc);
                $doc->view_url     = $doc->files[0]['view_url'];
                $doc->download_url = $doc->files[0]['download_url'];
            }
            $notifs = $wpdb->get_results($wpdb->prepare("SELECT * FROM $notifs_table WHERE user_id = %d ORDER BY created_at DESC LIMIT 50", $user_id));
            $users_list = array();
        }

        wp_send_json_success(array(
            'is_ceo'        => $is_ceo,
            'documents'     => $docs,
            'notifications' => $notifs,
            'users'         => $users_list,
        ));
    }

    private function build_doc_file_urls($doc) {
        $items = !empty($doc->files_json) ? json_decode($doc->files_json, true) : null;
        if (!is_array($items) || empty($items)) {
            $items = array(array('file_name' => $doc->file_name));
        }
        $nonce = wp_create_nonce('cmc_file_' . $doc->id);
        $out = array();
        foreach ($items as $idx => $it) {
            $out[] = array(
                'file_name'    => $it['file_name'] ?? $doc->file_name,
                'view_url'     => add_query_arg(array('cmc_portal_file' => $doc->id, 'file_idx' => $idx, 'mode' => 'view', '_wpnonce' => $nonce), home_url('/')),
                'download_url' => add_query_arg(array('cmc_portal_file' => $doc->id, 'file_idx' => $idx, 'mode' => 'download', '_wpnonce' => $nonce), home_url('/')),
            );
        }
        return $out;
    }

    public function ajax_mark_seen() {
        check_ajax_referer('cmc_portal_nonce', 'nonce');
        if (!$this->is_ceo()) {
            wp_send_json_error(array('message' => 'Unauthorized'));
        }
        $doc_id = intval($_POST['doc_id'] ?? 0);
        if (!$doc_id) wp_send_json_error();

        global $wpdb;
        $docs_table = $wpdb->prefix . 'cmc_portal_documents';
        $doc = $wpdb->get_row($wpdb->prepare("SELECT * FROM $docs_table WHERE id = %d", $doc_id));
        if ($doc && $doc->status === 'pending') {
            $wpdb->update(
                $docs_table,
                array('status' => 'seen', 'seen_at' => current_time('mysql')),
                array('id' => $doc_id),
                array('%s', '%s'),
                array('%d')
            );
            $this->notify_user($doc->user_id, $doc_id, 'Your document "' . $doc->title . '" was seen by the CEO.', 'Document Seen by CEO: ' . $doc->title);
        }
        wp_send_json_success();
    }

    public function ajax_review() {
        check_ajax_referer('cmc_portal_nonce', 'nonce');
        if (!$this->is_ceo()) {
            wp_send_json_error(array('message' => 'Unauthorized'));
        }

        $doc_id = intval($_POST['doc_id'] ?? 0);
        $status = sanitize_text_field($_POST['status'] ?? '');
        $note   = sanitize_textarea_field($_POST['note'] ?? '');

        if (!$doc_id || !in_array($status, array('approved', 'disapproved'), true)) {
            wp_send_json_error(array('message' => 'Invalid review parameters.'));
        }

        global $wpdb;
        $docs_table = $wpdb->prefix . 'cmc_portal_documents';
        $doc = $wpdb->get_row($wpdb->prepare("SELECT * FROM $docs_table WHERE id = %d", $doc_id));
        if (!$doc) {
            wp_send_json_error(array('message' => 'Document not found.'));
        }

        $update_data = array(
            'status'      => $status,
            'ceo_note'    => $note,
            'reviewed_at' => current_time('mysql'),
        );
        if (empty($doc->seen_at)) {
            $update_data['seen_at'] = current_time('mysql');
        }

        $wpdb->update($docs_table, $update_data, array('id' => $doc_id));

        $label = ($status === 'approved') ? 'Approved' : 'Disapproved';
        $msg = 'Your document "' . $doc->title . '" (for: ' . $doc->purpose . ') has been ' . $label . '.';
        if (!empty($note)) {
            $msg .= ' Note: ' . $note;
        }

        $this->notify_user($doc->user_id, $doc_id, $msg, 'Document ' . $label . ': ' . $doc->title);

        wp_send_json_success(array('message' => 'Document marked as ' . $label . '.'));
    }

    public function ajax_delete_doc() {
        check_ajax_referer('cmc_portal_nonce', 'nonce');
        if (!$this->is_ceo()) {
            wp_send_json_error(array('message' => 'Unauthorized'));
        }
        $doc_id = intval($_POST['doc_id'] ?? 0);
        if (!$doc_id) wp_send_json_error(array('message' => 'Invalid document ID.'));

        global $wpdb;
        $docs_table   = $wpdb->prefix . 'cmc_portal_documents';
        $notifs_table = $wpdb->prefix . 'cmc_portal_notifications';

        $doc = $wpdb->get_row($wpdb->prepare("SELECT * FROM $docs_table WHERE id = %d", $doc_id));
        if (!$doc) {
            wp_send_json_error(array('message' => 'Document not found.'));
        }

        $items = !empty($doc->files_json) ? json_decode($doc->files_json, true) : null;
        if (is_array($items) && !empty($items)) {
            foreach ($items as $it) {
                $fp = trailingslashit($this->get_upload_dir()) . ($it['file_path'] ?? '');
                if (!empty($it['file_path']) && file_exists($fp)) @unlink($fp);
            }
        } else {
            $file_path = trailingslashit($this->get_upload_dir()) . $doc->file_path;
            if (file_exists($file_path)) @unlink($file_path);
        }

        $wpdb->delete($notifs_table, array('document_id' => $doc_id), array('%d'));
        $wpdb->delete($docs_table, array('id' => $doc_id), array('%d'));
        $this->log_audit('delete_doc', $doc_id, 'CEO deleted document: ' . $doc->title);

        wp_send_json_success(array('message' => 'Document deleted.'));
    }

    public function ajax_delete_user() {
        check_ajax_referer('cmc_portal_nonce', 'nonce');
        if (!$this->is_ceo()) {
            wp_send_json_error(array('message' => 'Unauthorized'));
        }
        $target_uid = intval($_POST['user_id'] ?? 0);
        if (!$target_uid || $target_uid === get_current_user_id()) {
            wp_send_json_error(array('message' => 'Invalid user ID.'));
        }
        if (user_can($target_uid, 'manage_options')) {
            wp_send_json_error(array('message' => 'Cannot delete an administrator account.'));
        }

        global $wpdb;
        $docs_table   = $wpdb->prefix . 'cmc_portal_documents';
        $notifs_table = $wpdb->prefix . 'cmc_portal_notifications';

        $user_docs = $wpdb->get_results($wpdb->prepare("SELECT * FROM $docs_table WHERE user_id = %d", $target_uid));
        foreach ($user_docs as $ud) {
            $fp = trailingslashit($this->get_upload_dir()) . $ud->file_path;
            if (file_exists($fp)) @unlink($fp);
        }

        $wpdb->delete($docs_table, array('user_id' => $target_uid), array('%d'));
        $wpdb->delete($notifs_table, array('user_id' => $target_uid), array('%d'));

        require_once(ABSPATH . 'wp-admin/includes/user.php');
        wp_delete_user($target_uid);
        $this->log_audit('delete_user', 0, 'CEO deleted user ID: ' . $target_uid);

        wp_send_json_success(array('message' => 'User and their documents deleted.'));
    }

    private function send_portal_email($to, $subject, $html_body) {
        $from_email = (strtolower($to) === strtolower(CMC_PORTAL_CEO_EMAIL))
            ? 'portal@cmctitle19.com'
            : CMC_PORTAL_CEO_EMAIL;
        $headers = array(
            'Content-Type: text/html; charset=UTF-8',
            'From: Compass Title19 Consultants <' . $from_email . '>',
            'Reply-To: Compass Title19 Consultants <' . CMC_PORTAL_CEO_EMAIL . '>',
        );
        return wp_mail($to, $subject, $html_body, $headers);
    }

    private function build_email_html($heading, $content_html, $cta_text, $cta_url) {
        return '<!DOCTYPE html><html><body style="margin:0;padding:0;background:#f1f5f9;font-family:Arial,Helvetica,sans-serif;">'
            . '<table width="100%" cellpadding="0" cellspacing="0" style="padding:32px 16px;"><tr><td align="center">'
            . '<table width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;background:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #e2e8f0;">'
            . '<tr><td style="background:#1E3F70;padding:24px 32px;color:#ffffff;">'
            . '<div style="font-size:12px;text-transform:uppercase;letter-spacing:1px;color:#cbd5e1;margin-bottom:4px;">Compass Title19 Consultants LLC</div>'
            . '<div style="font-size:20px;font-weight:700;">' . esc_html($heading) . '</div>'
            . '</td></tr>'
            . '<tr><td style="padding:28px 32px;color:#334155;font-size:15px;line-height:1.6;">'
            . $content_html
            . '<div style="margin-top:24px;">'
            . '<a href="' . esc_url($cta_url) . '" style="display:inline-block;background:#e67e22;color:#ffffff;text-decoration:none;padding:12px 24px;border-radius:8px;font-weight:700;font-size:14px;">' . esc_html($cta_text) . '</a>'
            . '</div>'
            . '</td></tr>'
            . '<tr><td style="background:#f8fafc;padding:16px 32px;font-size:12px;color:#64748b;border-top:1px solid #e2e8f0;">'
            . 'This is an automated notification from Compass Title19 Consultants LLC. Please do not reply to this message if you have already signed in.'
            . '</td></tr>'
            . '</table></td></tr></table></body></html>';
    }

    private function notify_user($user_id, $doc_id, $message, $email_subject) {
        global $wpdb;
        $notifs_table = $wpdb->prefix . 'cmc_portal_notifications';
        $wpdb->insert(
            $notifs_table,
            array(
                'user_id'     => $user_id,
                'document_id' => $doc_id,
                'message'     => $message,
                'is_read'     => 0,
                'created_at'  => current_time('mysql'),
            ),
            array('%d', '%d', '%s', '%d', '%s')
        );

        $user = get_userdata($user_id);
        if ($user && !empty($user->user_email)) {
            $body_html = $this->build_email_html(
                'Document Update',
                '<p>Hello ' . esc_html($user->display_name) . ',</p><p>Your document submission has a new status update in your Compass Title19 Client Portal. Sign in to view the update.</p>',
                'View in Client Portal',
                home_url('/client-portal/')
            );
            $this->send_portal_email($user->user_email, 'Your document status has been updated', $body_html);
        }
    }

    public function ajax_mark_notif_read() {
        check_ajax_referer('cmc_portal_nonce', 'nonce');
        if (!is_user_logged_in()) wp_send_json_error();

        global $wpdb;
        $notifs_table = $wpdb->prefix . 'cmc_portal_notifications';
        $wpdb->update(
            $notifs_table,
            array('is_read' => 1),
            array('user_id' => get_current_user_id()),
            array('%d'),
            array('%d')
        );
        wp_send_json_success();
    }

    public function handle_file_stream() {
        if (empty($_GET['cmc_portal_file'])) return;

        $doc_id = intval($_GET['cmc_portal_file']);
        $nonce  = $_GET['_wpnonce'] ?? '';
        $mode   = ($_GET['mode'] ?? 'view') === 'download' ? 'download' : 'view';

        if (!is_user_logged_in() || !wp_verify_nonce($nonce, 'cmc_file_' . $doc_id)) {
            wp_die('Unauthorized access.', 'Unauthorized', array('response' => 403));
        }

        global $wpdb;
        $docs_table = $wpdb->prefix . 'cmc_portal_documents';
        $doc = $wpdb->get_row($wpdb->prepare("SELECT * FROM $docs_table WHERE id = %d", $doc_id));
        if (!$doc) {
            wp_die('Document not found.', 'Not Found', array('response' => 404));
        }

        $user_id = get_current_user_id();
        $is_ceo  = $this->is_ceo($user_id);

        if (!$is_ceo && intval($doc->user_id) !== $user_id) {
            wp_die('Forbidden.', 'Forbidden', array('response' => 403));
        }

        // Auto-mark seen when CEO views or downloads a pending document
        if ($is_ceo && $doc->status === 'pending') {
            $wpdb->update(
                $docs_table,
                array('status' => 'seen', 'seen_at' => current_time('mysql')),
                array('id' => $doc_id)
            );
            $this->notify_user($doc->user_id, $doc_id, 'Your document "' . $doc->title . '" was seen by the CEO.', 'Document Seen by CEO: ' . $doc->title);
        }
        $this->log_audit($mode, $doc_id, 'File ' . $mode, $user_id);

        $idx   = intval($_GET['file_idx'] ?? 0);
        $items = !empty($doc->files_json) ? json_decode($doc->files_json, true) : null;
        if (is_array($items) && isset($items[$idx])) {
            $target_path = $items[$idx]['file_path'];
            $target_name = $items[$idx]['file_name'];
            $target_mime = $items[$idx]['mime_type'] ?? $doc->mime_type;
        } else {
            $target_path = $doc->file_path;
            $target_name = $doc->file_name;
            $target_mime = $doc->mime_type;
        }

        $file_path = trailingslashit($this->get_upload_dir()) . $target_path;
        if (!file_exists($file_path)) {
            wp_die('File missing on server.', 'Not Found', array('response' => 404));
        }

        $disposition = ($mode === 'download') ? 'attachment' : 'inline';
        header('Content-Type: ' . ($target_mime ?: 'application/octet-stream'));
        header('Content-Disposition: ' . $disposition . '; filename="' . basename($target_name) . '"');
        header('Content-Length: ' . filesize($file_path));
        header('X-Content-Type-Options: nosniff');
        readfile($file_path);
        exit;
    }

    public function render_portal_shortcode() {
        if (!defined('DONOTCACHEPAGE')) {
            define('DONOTCACHEPAGE', true);
        }
        if (!headers_sent()) {
            header('X-LiteSpeed-Cache-Control: no-cache');
        }
        $nonce      = wp_create_nonce('cmc_portal_nonce');
        $ajax_url   = admin_url('admin-ajax.php');
        $logged_in  = is_user_logged_in();
        $user       = $logged_in ? wp_get_current_user() : null;
        $is_ceo     = $logged_in ? $this->is_ceo($user->ID) : false;

        ob_start();
        ?>
        <div id="cmc-portal-root" data-ajax="<?php echo esc_url($ajax_url); ?>" data-nonce="<?php echo esc_attr($nonce); ?>" data-logged-in="<?php echo $logged_in ? '1' : '0'; ?>" data-ceo="<?php echo $is_ceo ? '1' : '0'; ?>">
          <style>
            #cmc-portal-root { font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #0f172a; background: #f8fafc; min-height: 75vh; }
            .cmc-p-wrap { max-width: 1260px; margin: 0 auto; padding: 40px 20px 72px; }
            .cmc-p-hero { background: linear-gradient(135deg, #1E3F70 0%, #142B4E 100%); color: #fff; border-radius: 20px; padding: 60px 40px; text-align: center; box-shadow: 0 20px 45px rgba(30,63,112,0.18); }
            .cmc-p-badge { display: inline-flex; align-items: center; gap: 8px; background: rgba(255,255,255,0.14); color: #fff; padding: 7px 16px; border-radius: 999px; font-size: 12px; font-weight: 700; letter-spacing: 0.06em; text-transform: uppercase; margin-bottom: 18px; }
            .cmc-p-hero h1 { font-size: 38px; font-weight: 800; margin: 0 0 14px; color: #fff; line-height: 1.18; }
            .cmc-p-hero p { font-size: 16px; color: #e2e8f0; max-width: 680px; margin: 0 auto 30px; line-height: 1.65; }
            .cmc-p-btn { display: inline-flex; align-items: center; justify-content: center; gap: 8px; background: #e67e22; color: #fff; border: none; border-radius: 10px; padding: 13px 26px; font-size: 15px; font-weight: 700; cursor: pointer; transition: all 0.2s; text-decoration: none; }
            .cmc-p-btn:hover { background: #d35400; transform: translateY(-1px); color: #fff; }
            .cmc-p-btn-navy { background: #1E3F70; }
            .cmc-p-btn-navy:hover { background: #142B4E; }
            .cmc-p-btn-outline { background: #fff; color: #1E3F70; border: 1px solid #cbd5e1; }
            .cmc-p-btn-outline:hover { background: #f1f5f9; color: #1E3F70; }
            .cmc-p-features { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 22px; margin-top: 32px; }
            .cmc-p-card { background: #fff; border: 1px solid #e2e8f0; border-radius: 16px; padding: 26px; box-shadow: 0 4px 16px rgba(15,23,42,0.04); }
            .cmc-p-card-icon { width: 42px; height: 42px; border-radius: 10px; background: #eff6ff; color: #1E3F70; display: flex; align-items: center; justify-content: center; margin-bottom: 14px; }
            .cmc-p-card h3 { font-size: 17px; font-weight: 700; color: #1E3F70; margin: 0 0 8px; }
            .cmc-p-card p { font-size: 14px; color: #475569; margin: 0; line-height: 1.6; }

            /* Dashboard Shell */
            .cmc-dash-shell { display: grid; grid-template-columns: 260px 1fr; gap: 24px; align-items: start; }
            .cmc-sidebar { background: #1E3F70; color: #fff; border-radius: 18px; padding: 22px 16px; box-shadow: 0 12px 30px rgba(30,63,112,0.16); position: sticky; top: 24px; }
            .cmc-user-box { display: flex; align-items: center; gap: 12px; padding: 10px 12px 18px; border-bottom: 1px solid rgba(255,255,255,0.12); margin-bottom: 16px; }
            .cmc-avatar { width: 40px; height: 40px; border-radius: 10px; background: #e67e22; color: #fff; font-weight: 800; font-size: 16px; display: flex; align-items: center; justify-content: center; flex-shrink: 0; }
            .cmc-user-meta { overflow: hidden; }
            .cmc-user-name { font-size: 14px; font-weight: 700; color: #fff; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
            .cmc-user-role { font-size: 11px; color: #cbd5e1; text-transform: uppercase; letter-spacing: 0.05em; margin-top: 2px; }
            .cmc-side-nav { display: flex; flex-direction: column; gap: 6px; }
            .cmc-side-btn { display: flex; align-items: center; justify-content: space-between; width: 100%; padding: 11px 14px; border-radius: 10px; border: none; background: transparent; color: #cbd5e1; font-size: 14px; font-weight: 600; cursor: pointer; transition: all 0.15s; text-align: left; }
            .cmc-side-btn-left { display: flex; align-items: center; gap: 10px; }
            .cmc-side-btn:hover { background: rgba(255,255,255,0.08); color: #fff; }
            .cmc-side-btn.active { background: #ffffff; color: #1E3F70; font-weight: 700; box-shadow: 0 4px 12px rgba(0,0,0,0.12); }
            .cmc-side-logout { margin-top: 18px; padding-top: 14px; border-top: 1px solid rgba(255,255,255,0.12); }
            .cmc-p-notif-dot { background: #e67e22; color: #fff; font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; }

            /* Spinner */
            @keyframes cmc-spin { to { transform: rotate(360deg); } }
            .cmc-spinner { display: inline-block; width: 15px; height: 15px; border: 2px solid rgba(255,255,255,0.35); border-top-color: #fff; border-radius: 50%; animation: cmc-spin 0.65s linear infinite; flex-shrink: 0; }
            .cmc-spinner-dark { border-color: rgba(30,63,112,0.2); border-top-color: #1E3F70; }
            button:disabled { opacity: 0.72; cursor: not-allowed !important; }

            @media (max-width: 900px) {
              .cmc-p-wrap { padding: 16px 12px 92px; }
              .cmc-p-hero { padding: 36px 20px; }
              .cmc-p-hero h1 { font-size: 26px; }
              .cmc-dash-shell { grid-template-columns: 1fr; gap: 16px; }
              .cmc-sidebar { position: fixed; bottom: 0; left: 0; right: 0; top: auto; z-index: 9999; border-radius: 18px 18px 0 0; padding: 8px 12px; display: flex; align-items: center; justify-content: space-around; box-shadow: 0 -8px 28px rgba(15,23,42,0.22); }
              .cmc-user-box { display: none; }
              .cmc-side-nav { flex-direction: row; flex: 1; justify-content: space-around; gap: 4px; }
              .cmc-side-logout { margin-top: 0; padding-top: 0; border-top: none; margin-left: 4px; }
              .cmc-side-btn { width: auto; padding: 10px 14px; justify-content: center; position: relative; }
              .cmc-side-label { display: none; }
              .cmc-p-notif-dot { position: absolute; top: 4px; right: 6px; padding: 1px 5px; font-size: 10px; }
              .cmc-kpi-grid { grid-template-columns: repeat(2, 1fr); gap: 10px; }
              .cmc-toolbar { flex-direction: row; flex-wrap: nowrap; gap: 8px; }
              .cmc-search-input { flex: 1; min-width: 0; max-width: none; }
              .cmc-filter-select { width: auto; max-width: 140px; padding: 10px 8px; font-size: 13px; }
              .cmc-p-table-wrap { background: transparent; border: none; box-shadow: none; }
              table.cmc-p-table thead { display: none; }
              table.cmc-p-table, table.cmc-p-table tbody, table.cmc-p-table tr, table.cmc-p-table td { display: block; width: 100%; box-sizing: border-box; }
              table.cmc-p-table tr { background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; padding: 14px; margin-bottom: 12px; box-shadow: 0 2px 10px rgba(15,23,42,0.04); }
              table.cmc-p-table td { padding: 8px 0; border-bottom: 1px solid #f1f5f9; }
              table.cmc-p-table td:last-child { border-bottom: none; padding-top: 12px; }
              table.cmc-p-table td::before { content: attr(data-label); display: block; font-size: 11px; font-weight: 700; color: #64748b; text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 4px; }
            }

            /* Main Area & KPIs */
            .cmc-main-area { min-width: 0; }
            .cmc-main-header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 20px; }
            .cmc-main-header h2 { margin: 0; font-size: 24px; font-weight: 800; color: #1E3F70; }
            .cmc-kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 14px; margin-bottom: 22px; }
            .cmc-kpi { background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; padding: 16px 18px; box-shadow: 0 2px 8px rgba(15,23,42,0.03); }
            .cmc-kpi-label { font-size: 12px; font-weight: 700; color: #64748b; text-transform: uppercase; letter-spacing: 0.04em; }
            .cmc-kpi-val { font-size: 26px; font-weight: 800; color: #1E3F70; margin-top: 6px; }

            /* Toolbar & Table */
            .cmc-toolbar { display: flex; flex-wrap: nowrap; gap: 12px; margin-bottom: 16px; align-items: center; width: 100%; box-sizing: border-box; }
            .cmc-search-input { padding: 10px 14px; border: 1px solid #cbd5e1; border-radius: 10px; font-size: 14px; min-width: 0; flex: 1 1 0; width: 100%; max-width: none; background: #fff; box-sizing: border-box; }
            .cmc-filter-select { padding: 10px 14px; border: 1px solid #cbd5e1; border-radius: 10px; font-size: 14px; min-width: 0; flex: 1 1 0; width: 100%; max-width: none; background: #fff; color: #0f172a; font-weight: 600; box-sizing: border-box; }
            .cmc-p-table-wrap { overflow-x: auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 16px; box-shadow: 0 4px 16px rgba(15,23,42,0.04); }
            table.cmc-p-table { width: 100%; border-collapse: collapse; font-size: 14px; }
            table.cmc-p-table th { background: #f8fafc; text-align: left; padding: 14px 18px; font-weight: 700; color: #1E3F70; border-bottom: 1px solid #e2e8f0; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
            table.cmc-p-table td { padding: 16px 18px; border-bottom: 1px solid #f1f5f9; vertical-align: middle; }
            table.cmc-p-table tr:hover td { background: #f8fafc; }
            .cmc-status { display: inline-flex; align-items: center; gap: 5px; padding: 5px 11px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; }
            .cmc-status-pending { background: #fef3c7; color: #92400e; }
            .cmc-status-seen { background: #e0f2fe; color: #0369a1; }
            .cmc-status-approved { background: #dcfce7; color: #166534; }
            .cmc-status-disapproved { background: #fee2e2; color: #991b1b; }
            .cmc-p-actions { display: flex; gap: 6px; flex-wrap: wrap; }
            .cmc-p-sm-btn { display: inline-flex; align-items: center; gap: 5px; padding: 7px 11px; font-size: 12px; font-weight: 700; border-radius: 8px; border: 1px solid #cbd5e1; background: #fff; color: #1E3F70; cursor: pointer; text-decoration: none; transition: all 0.15s; }
            .cmc-p-sm-btn:hover { background: #f1f5f9; }
            .cmc-p-sm-approve { background: #16a34a; color: #fff; border-color: #16a34a; }
            .cmc-p-sm-approve:hover { background: #15803d; }
            .cmc-p-sm-disapprove { background: #dc2626; color: #fff; border-color: #dc2626; }
            .cmc-p-sm-disapprove:hover { background: #b91c1c; }

            /* Dropzone */
            .cmc-dropzone { border: 2px dashed #cbd5e1; border-radius: 14px; padding: 28px 20px; text-align: center; background: #f8fafc; cursor: pointer; transition: all 0.2s; }
            .cmc-dropzone:hover, .cmc-dropzone.dragover { border-color: #1E3F70; background: #eff6ff; }
            .cmc-dropzone input[type="file"] { display: none; }

            /* Modal */
            .cmc-p-modal-backdrop { position: fixed; inset: 0; background: rgba(15,23,42,0.65); display: none; align-items: center; justify-content: center; z-index: 99999; padding: 16px; backdrop-filter: blur(2px); }
            .cmc-p-modal-backdrop.open { display: flex; }
            .cmc-p-modal { background: #fff; border-radius: 18px; width: 100%; max-width: 440px; padding: 28px; position: relative; box-shadow: 0 25px 50px rgba(0,0,0,0.25); box-sizing: border-box; }
            #cmc-doc-modal .cmc-p-modal { max-width: 560px; height: 80vh; max-height: 80vh; overflow-y: auto; }
            .cmc-p-close { position: absolute; top: 14px; right: 14px; width: 32px !important; height: 32px !important; min-width: 0 !important; min-height: 0 !important; padding: 0 !important; margin: 0 !important; background: #f1f5f9 !important; border: none !important; border-radius: 8px !important; font-size: 20px !important; line-height: 1 !important; color: #475569 !important; cursor: pointer; display: flex; align-items: center; justify-content: center; }
            .cmc-p-close:hover { background: #e2e8f0 !important; color: #0f172a !important; }
            .cmc-p-tabs { display: flex; border-bottom: 2px solid #e2e8f0; margin-bottom: 20px; gap: 12px; }
            .cmc-p-tab { flex: 1; padding: 10px; text-align: center; font-weight: 700; font-size: 14px; color: #64748b; cursor: pointer; border-bottom: 2px solid transparent; margin-bottom: -2px; background: none; border-top: none; border-left: none; border-right: none; }
            .cmc-p-tab.active { color: #1E3F70; border-bottom-color: #1E3F70; }
            .cmc-p-field { margin-bottom: 15px; }
            .cmc-p-field label { display: block; font-size: 13px; font-weight: 700; color: #334155; margin-bottom: 6px; }
            .cmc-p-field input, .cmc-p-field textarea, .cmc-p-field select { width: 100%; padding: 11px 13px; border: 1px solid #cbd5e1; border-radius: 9px; font-size: 14px; box-sizing: border-box; }
            .cmc-p-msg { font-size: 13px; margin-bottom: 14px; padding: 11px 14px; border-radius: 9px; display: none; font-weight: 600; }
            .cmc-p-msg.err { display: block; background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
            .cmc-p-msg.ok { display: block; background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; }
          </style>

          <div class="cmc-p-wrap">
            <?php if (!$logged_in): ?>
              <div class="cmc-p-hero">
                <div class="cmc-p-badge">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                  Compass Title19 Secure Portal
                </div>
                <h1>Client Document Upload &amp; Review Portal</h1>
                <p>Securely upload collaboration documents, financial records, and Title 19 paperwork for direct review by our CEO. Track when your documents are seen, approved, or require updates in real time.</p>
                <button type="button" class="cmc-p-btn" id="cmc-open-auth">
                  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"></path><polyline points="10 17 15 12 10 7"></polyline><line x1="15" y1="12" x2="3" y2="12"></line></svg>
                  Sign In or Register
                </button>
              </div>
              <div class="cmc-p-features">
                <div class="cmc-p-card">
                  <div class="cmc-p-card-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path><circle cx="12" cy="7" r="4"></circle></svg></div>
                  <h3>1. Quick Registration</h3>
                  <p>Create your portal account in seconds using your name, email, phone number, and password. Sign in anytime with either your email or phone number.</p>
                </div>
                <div class="cmc-p-card">
                  <div class="cmc-p-card-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="17 8 12 3 7 8"></polyline><line x1="12" y1="3" x2="12" y2="15"></line></svg></div>
                  <h3>2. Secure Document Upload</h3>
                  <p>Upload PDFs, Word documents, or images with the specific purpose for your submission. Our CEO is notified immediately via email.</p>
                </div>
                <div class="cmc-p-card">
                  <div class="cmc-p-card-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path><path d="M13.73 21a2 2 0 0 1-3.46 0"></path></svg></div>
                  <h3>3. Real-Time Status &amp; Alerts</h3>
                  <p>See exactly when your document is Seen, Approved, or Disapproved—complete with CEO feedback—both in your dashboard and via email.</p>
                </div>
              </div>

              <!-- Auth Modal -->
              <div class="cmc-p-modal-backdrop" id="cmc-auth-modal">
                <div class="cmc-p-modal">
                  <button type="button" class="cmc-p-close" id="cmc-close-auth">&times;</button>
                  <div class="cmc-p-tabs">
                    <button type="button" class="cmc-p-tab active" data-tab="login">Sign In</button>
                    <button type="button" class="cmc-p-tab" data-tab="register">Register</button>
                  </div>
                  <div class="cmc-p-msg" id="cmc-auth-msg"></div>

                  <form id="cmc-login-form">
                    <div class="cmc-p-field">
                      <label>Email or Phone Number</label>
                      <input type="text" name="identifier" required placeholder="you@example.com or 8605551234">
                    </div>
                    <div class="cmc-p-field">
                      <label>Password</label>
                      <input type="password" name="password" required placeholder="Enter your password">
                    </div>
                    <div style="text-align:right;margin-bottom:14px;">
                      <a href="#" id="cmc-show-forgot" style="font-size:13px;color:#1E3F70;font-weight:600;text-decoration:none;">Forgot Password?</a>
                    </div>
                    <button type="submit" class="cmc-p-btn cmc-p-btn-navy" style="width:100%;">Sign In</button>
                  </form>

                  <form id="cmc-forgot-form" style="display:none;">
                    <div class="cmc-p-field">
                      <label>Account Email Address</label>
                      <input type="email" name="email" required placeholder="you@example.com">
                    </div>
                    <button type="submit" class="cmc-p-btn cmc-p-btn-navy" style="width:100%;margin-bottom:10px;">Send Reset Link</button>
                    <div style="text-align:center;">
                      <a href="#" id="cmc-back-login" style="font-size:13px;color:#64748b;font-weight:600;text-decoration:none;">Back to Sign In</a>
                    </div>
                  </form>

                  <form id="cmc-register-form" style="display:none;">
                    <div class="cmc-p-field">
                      <label>Full Name</label>
                      <input type="text" name="name" required placeholder="Jane Doe">
                    </div>
                    <div class="cmc-p-field">
                      <label>Email Address</label>
                      <input type="email" name="email" required placeholder="jane@example.com">
                    </div>
                    <div class="cmc-p-field">
                      <label>Phone Number</label>
                      <input type="tel" name="phone" required placeholder="(860) 555-1234">
                    </div>
                    <div class="cmc-p-field">
                      <label>Password</label>
                      <input type="password" name="password" required placeholder="Create a password">
                    </div>
                    <button type="submit" class="cmc-p-btn" style="width:100%;">Create Account &amp; Enter Portal</button>
                  </form>
                </div>
              </div>

            <?php else: ?>
              <?php $initials = strtoupper(substr($user->display_name ?: 'U', 0, 1)); ?>
              <div class="cmc-dash-shell">
                <aside class="cmc-sidebar">
                  <div class="cmc-user-box">
                    <div class="cmc-avatar"><?php echo esc_html($initials); ?></div>
                    <div class="cmc-user-meta">
                      <div class="cmc-user-name"><?php echo esc_html($user->display_name); ?></div>
                      <div class="cmc-user-role"><?php echo $is_ceo ? 'CEO / Reviewer' : 'Client Portal'; ?></div>
                    </div>
                  </div>
                  <nav class="cmc-side-nav">
                    <button type="button" class="cmc-side-btn active" data-pane="docs" title="<?php echo $is_ceo ? 'All Client Documents' : 'My Documents'; ?>">
                      <span class="cmc-side-btn-left">
                        <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline></svg>
                        <span class="cmc-side-label"><?php echo $is_ceo ? 'All Client Documents' : 'My Documents'; ?></span>
                      </span>
                    </button>
                    <?php if ($is_ceo): ?>
                    <button type="button" class="cmc-side-btn" data-pane="users" title="Registered Users">
                      <span class="cmc-side-btn-left">
                        <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"></path><circle cx="9" cy="7" r="4"></circle><path d="M23 21v-2a4 4 0 0 0-3-3.87"></path><path d="M16 3.13a4 4 0 0 1 0 7.75"></path></svg>
                        <span class="cmc-side-label">Registered Users</span>
                      </span>
                      <span class="cmc-p-notif-dot" id="cmc-users-count" style="background:rgba(255,255,255,0.2);">0</span>
                    </button>
                    <?php endif; ?>
                    <?php if (!$is_ceo): ?>
                    <button type="button" class="cmc-side-btn" data-pane="upload" title="Upload Document">
                      <span class="cmc-side-btn-left">
                        <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="17 8 12 3 7 8"></polyline><line x1="12" y1="3" x2="12" y2="15"></line></svg>
                        <span class="cmc-side-label">Upload Document</span>
                      </span>
                    </button>
                    <button type="button" class="cmc-side-btn" data-pane="notifs" title="Notifications">
                      <span class="cmc-side-btn-left">
                        <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path><path d="M13.73 21a2 2 0 0 1-3.46 0"></path></svg>
                        <span class="cmc-side-label">Notifications</span>
                      </span>
                      <span class="cmc-p-notif-dot" id="cmc-notif-count" style="display:none;">0</span>
                    </button>
                    <?php endif; ?>
                  </nav>
                  <div class="cmc-side-logout">
                    <button type="button" class="cmc-side-btn" id="cmc-logout-btn" title="Sign Out">
                      <span class="cmc-side-btn-left">
                        <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"></path><polyline points="16 17 21 12 16 7"></polyline><line x1="21" y1="12" x2="9" y2="12"></line></svg>
                        <span class="cmc-side-label">Sign Out</span>
                      </span>
                    </button>
                  </div>
                </aside>

                <main class="cmc-main-area">
                  <?php if (isset($_GET['verified']) && $_GET['verified'] === '1'): ?>
                    <div class="cmc-p-msg ok" style="display:block;margin-bottom:18px;">Your email address has been verified! You can now upload documents.</div>
                  <?php elseif (isset($_GET['verified']) && $_GET['verified'] === '0'): ?>
                    <div class="cmc-p-msg err" style="display:block;margin-bottom:18px;">Verification link is invalid or expired. Please request a new verification email below.</div>
                  <?php endif; ?>
                  <?php if (!$is_ceo && get_user_meta($user->ID, 'cmc_portal_email_verified', true) === '0'): ?>
                    <div class="cmc-p-card" style="background:#fffbeb;border-color:#fde68a;margin-bottom:20px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;">
                      <div>
                        <strong style="color:#92400e;">Email Verification Required</strong>
                        <p style="margin:4px 0 0;font-size:13px;color:#92400e;">Please click the verification link sent to <strong><?php echo esc_html($user->user_email); ?></strong> to enable document uploads.</p>
                      </div>
                      <button type="button" class="cmc-p-btn" id="cmc-resend-verify-btn" style="padding:9px 16px;font-size:13px;">Resend Verification Email</button>
                    </div>
                  <?php endif; ?>
                  <div id="cmc-pane-docs">
                    <div class="cmc-main-header">
                      <h2><?php echo $is_ceo ? 'CEO Document Review Dashboard' : 'My Documents'; ?></h2>
                      <?php if (!$is_ceo): ?>
                        <button type="button" class="cmc-p-btn" id="cmc-quick-upload-btn" style="padding:10px 18px;font-size:14px;">
                          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><line x1="12" y1="5" x2="12" y2="19"></line><line x1="5" y1="12" x2="19" y2="12"></line></svg>
                          New Upload
                        </button>
                      <?php endif; ?>
                    </div>

                    <div class="cmc-kpi-grid" id="cmc-kpi-grid">
                      <div class="cmc-kpi"><div class="cmc-kpi-label">Total</div><div class="cmc-kpi-val" id="kpi-total">0</div></div>
                      <div class="cmc-kpi"><div class="cmc-kpi-label">Pending</div><div class="cmc-kpi-val" id="kpi-pending" style="color:#d97706;">0</div></div>
                      <div class="cmc-kpi"><div class="cmc-kpi-label">Seen</div><div class="cmc-kpi-val" id="kpi-seen" style="color:#0284c7;">0</div></div>
                      <div class="cmc-kpi"><div class="cmc-kpi-label">Approved</div><div class="cmc-kpi-val" id="kpi-approved" style="color:#16a34a;">0</div></div>
                      <div class="cmc-kpi"><div class="cmc-kpi-label">Disapproved</div><div class="cmc-kpi-val" id="kpi-disapproved" style="color:#dc2626;">0</div></div>
                    </div>
                    <div class="cmc-toolbar">
                      <input type="text" class="cmc-search-input" id="cmc-search-docs" placeholder="Search by title, purpose, or client...">
                      <select class="cmc-filter-select" id="cmc-filter-status">
                        <option value="all">All Statuses</option>
                        <option value="pending">Pending</option>
                        <option value="seen">Seen</option>
                        <option value="approved">Approved</option>
                        <option value="disapproved">Disapproved</option>
                      </select>
                    </div>
                    <div class="cmc-p-table-wrap">
                      <table class="cmc-p-table">
                        <thead>
                          <tr>
                            <?php if ($is_ceo): ?><th>Client</th><?php endif; ?>
                            <th>Document</th>
                            <th>Status</th>
                            <th>Details</th>
                          </tr>
                        </thead>
                        <tbody id="cmc-docs-tbody">
                          <tr><td colspan="<?php echo $is_ceo ? 4 : 3; ?>">Loading documents...</td></tr>
                        </tbody>
                      </table>
                    </div>
                  </div>

                  <?php if (!$is_ceo): ?>
                  <div id="cmc-pane-upload" style="display:none;">
                    <div class="cmc-p-card" style="max-width:640px;">
                      <h3 style="margin-bottom:16px;">Upload Collaboration or Review Document</h3>
                      <div class="cmc-p-msg" id="cmc-upload-msg"></div>
                      <form id="cmc-upload-form" enctype="multipart/form-data">
                        <div class="cmc-p-field">
                          <label>Document Title</label>
                          <input type="text" name="title" required placeholder="e.g., 2026 Bank Statements or Collaboration Agreement">
                        </div>
                        <div class="cmc-p-field">
                          <label>Purpose / Reason for Upload</label>
                          <textarea name="purpose" rows="3" required placeholder="Briefly explain what this document is for..."></textarea>
                        </div>
                        <div class="cmc-p-field">
                          <label>Document Files (PDF, DOC, DOCX, JPG, PNG — Max 10MB each, multiple allowed)</label>
                          <label class="cmc-dropzone" id="cmc-dropzone">
                            <input type="file" name="document[]" id="cmc-file-input" multiple required accept=".pdf,.doc,.docx,.jpg,.jpeg,.png">
                            <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="#1E3F70" stroke-width="2" style="margin-bottom:8px;"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="17 8 12 3 7 8"></polyline><line x1="12" y1="3" x2="12" y2="15"></line></svg>
                            <div id="cmc-file-label" style="font-size:14px;font-weight:600;color:#1E3F70;">Click to browse or drag &amp; drop files here</div>
                          </label>
                        </div>
                        <button type="submit" class="cmc-p-btn cmc-p-btn-navy">Upload &amp; Notify CEO</button>
                      </form>
                    </div>
                  </div>

                  <div id="cmc-pane-notifs" style="display:none;">
                    <div class="cmc-p-card">
                      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;">
                        <h3 style="margin:0;">Notifications</h3>
                        <button type="button" class="cmc-p-sm-btn" id="cmc-mark-read-btn">Mark All as Read</button>
                      </div>
                      <div id="cmc-notifs-list">Loading notifications...</div>
                    </div>
                  </div>
                  <?php else: ?>
                  <div id="cmc-pane-users" style="display:none;">
                    <div class="cmc-p-table-wrap">
                      <table class="cmc-p-table">
                        <thead>
                          <tr>
                            <th>Name</th>
                            <th>Email</th>
                            <th>Phone</th>
                            <th>Registered</th>
                            <th>Documents</th>
                            <th>Actions</th>
                          </tr>
                        </thead>
                        <tbody id="cmc-users-tbody">
                          <tr><td colspan="5">Loading registered users...</td></tr>
                        </tbody>
                      </table>
                    </div>
                  </div>
                  <div class="cmc-p-modal-backdrop" id="cmc-review-modal">
                    <div class="cmc-p-modal">
                      <button type="button" class="cmc-p-close" id="cmc-close-review">&times;</button>
                      <h3 id="cmc-review-title" style="margin-top:0;color:#1E3F70;">Review Document</h3>
                      <form id="cmc-review-form">
                        <input type="hidden" name="doc_id" id="cmc-review-doc-id">
                        <input type="hidden" name="status" id="cmc-review-status">
                        <div class="cmc-p-field">
                          <label>Reason / Note for Client</label>
                          <textarea name="note" id="cmc-review-note" rows="3" placeholder="Optional note or reason for approval/disapproval..."></textarea>
                        </div>
                        <button type="submit" class="cmc-p-btn cmc-p-btn-navy" style="width:100%;">Submit Decision &amp; Notify Client</button>
                      </form>
                    </div>
                  </div>
                  <?php endif; ?>
                  <!-- Document Detail & Review Modal -->
                  <div class="cmc-p-modal-backdrop" id="cmc-doc-modal">
                    <div class="cmc-p-modal">
                      <button type="button" class="cmc-p-close" id="cmc-close-doc-modal" aria-label="Close">&times;</button>
                      <div id="cmc-doc-modal-body"></div>
                    </div>
                  </div>
                </main>
              </div>
            <?php endif; ?>
          </div>

          <script>
          (function(){
            const root = document.getElementById('cmc-portal-root');
            if (!root) return;
            const ajaxUrl = root.dataset.ajax;
            const nonce = root.dataset.nonce;
            const isLoggedIn = root.dataset.loggedIn === '1';
            const isCeo = root.dataset.ceo === '1';
            let allDocs = [];
            let allUsers = [];

            function setBtnLoading(btn, loading, label) {
              if (!btn) return;
              if (loading) {
                btn.dataset.origHtml = btn.innerHTML;
                btn.disabled = true;
                btn.innerHTML = '<span class="cmc-spinner"></span> ' + (label || 'Processing...');
              } else {
                btn.disabled = false;
                if (btn.dataset.origHtml) btn.innerHTML = btn.dataset.origHtml;
              }
            }

            if (!isLoggedIn) {
              const modal = document.getElementById('cmc-auth-modal');
              const openBtn = document.getElementById('cmc-open-auth');
              const closeBtn = document.getElementById('cmc-close-auth');
              const msgBox = document.getElementById('cmc-auth-msg');
              const loginForm = document.getElementById('cmc-login-form');
              const regForm = document.getElementById('cmc-register-form');
              const forgotForm = document.getElementById('cmc-forgot-form');

              openBtn.addEventListener('click', () => modal.classList.add('open'));
              closeBtn.addEventListener('click', () => modal.classList.remove('open'));
              document.getElementById('cmc-show-forgot').addEventListener('click', e => {
                e.preventDefault();
                msgBox.className = 'cmc-p-msg';
                loginForm.style.display = 'none';
                regForm.style.display = 'none';
                forgotForm.style.display = 'block';
              });
              document.getElementById('cmc-back-login').addEventListener('click', e => {
                e.preventDefault();
                msgBox.className = 'cmc-p-msg';
                forgotForm.style.display = 'none';
                loginForm.style.display = 'block';
              });
              document.querySelectorAll('.cmc-p-tab').forEach(tab => {
                tab.addEventListener('click', () => {
                  document.querySelectorAll('.cmc-p-tab').forEach(t => t.classList.remove('active'));
                  tab.classList.add('active');
                  msgBox.className = 'cmc-p-msg';
                  forgotForm.style.display = 'none';
                  loginForm.style.display = (tab.dataset.tab === 'login') ? 'block' : 'none';
                  regForm.style.display = (tab.dataset.tab === 'register') ? 'block' : 'none';
                });
              });

              async function handleAuth(form, action) {
                const btn = form.querySelector('button[type="submit"]');
                setBtnLoading(btn, true, action === 'cmc_portal_login' ? 'Signing In...' : 'Creating Account...');
                const fd = new FormData(form);
                fd.append('action', action);
                fd.append('nonce', nonce);
                try {
                  const res = await fetch(ajaxUrl, { method: 'POST', body: fd });
                  const json = await res.json();
                  msgBox.textContent = json.data ? json.data.message : 'Error';
                  msgBox.className = 'cmc-p-msg ' + (json.success ? 'ok' : 'err');
                  if (json.success) {
                    setTimeout(() => window.location.reload(), 600);
                    return;
                  }
                } catch (err) {
                  msgBox.textContent = 'Network error. Please try again.';
                  msgBox.className = 'cmc-p-msg err';
                }
                setBtnLoading(btn, false);
              }
              loginForm.addEventListener('submit', e => { e.preventDefault(); handleAuth(loginForm, 'cmc_portal_login'); });
              regForm.addEventListener('submit', e => { e.preventDefault(); handleAuth(regForm, 'cmc_portal_register'); });
              forgotForm.addEventListener('submit', e => { e.preventDefault(); handleAuth(forgotForm, 'cmc_portal_forgot'); });
              return;
            }

            // 30-minute idle session timeout
            let idleTimer;
            function resetIdleTimer() {
              clearTimeout(idleTimer);
              idleTimer = setTimeout(async () => {
                const fd = new FormData();
                fd.append('action', 'cmc_portal_logout');
                fd.append('nonce', nonce);
                await fetch(ajaxUrl, { method: 'POST', body: fd });
                window.location.reload();
              }, 30 * 60 * 1000);
            }
            ['mousemove', 'keydown', 'click', 'scroll'].forEach(evt => document.addEventListener(evt, resetIdleTimer, { passive: true }));
            resetIdleTimer();

            document.getElementById('cmc-logout-btn').addEventListener('click', async function() {
              setBtnLoading(this, true, 'Signing Out...');
              const fd = new FormData();
              fd.append('action', 'cmc_portal_logout');
              fd.append('nonce', nonce);
              await fetch(ajaxUrl, { method: 'POST', body: fd });
              window.location.reload();
            });

            function switchPane(pane) {
              document.querySelectorAll('.cmc-side-btn[data-pane]').forEach(b => {
                b.classList.toggle('active', b.dataset.pane === pane);
              });
              ['docs', 'upload', 'notifs', 'users'].forEach(p => {
                const el = document.getElementById('cmc-pane-' + p);
                if (el) el.style.display = (p === pane) ? 'block' : 'none';
              });
            }

            document.querySelectorAll('.cmc-side-btn[data-pane]').forEach(btn => {
              btn.addEventListener('click', () => switchPane(btn.dataset.pane));
            });

            const quickBtn = document.getElementById('cmc-quick-upload-btn');
            if (quickBtn) quickBtn.addEventListener('click', () => switchPane('upload'));

            const resendBtn = document.getElementById('cmc-resend-verify-btn');
            if (resendBtn) {
              resendBtn.addEventListener('click', async function() {
                setBtnLoading(this, true, 'Sending...');
                const fd = new FormData();
                fd.append('action', 'cmc_portal_resend_verify');
                fd.append('nonce', nonce);
                try {
                  const res = await fetch(ajaxUrl, { method: 'POST', body: fd });
                  const json = await res.json();
                  alert(json.data ? json.data.message : 'Done');
                } catch (e) {
                  alert('Failed to send email. Please try again.');
                }
                setBtnLoading(this, false);
              });
            }

            if (!isCeo) {
              const fileInput = document.getElementById('cmc-file-input');
              const fileLabel = document.getElementById('cmc-file-label');
              const dropzone = document.getElementById('cmc-dropzone');
              if (fileInput) {
                fileInput.addEventListener('change', () => {
                  if (fileInput.files.length > 1) {
                    fileLabel.textContent = fileInput.files.length + ' files selected';
                  } else if (fileInput.files.length === 1) {
                    fileLabel.textContent = fileInput.files[0].name;
                  }
                });
                dropzone.addEventListener('dragover', e => { e.preventDefault(); dropzone.classList.add('dragover'); });
                dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
                dropzone.addEventListener('drop', e => {
                  e.preventDefault();
                  dropzone.classList.remove('dragover');
                  if (e.dataTransfer.files.length) {
                    fileInput.files = e.dataTransfer.files;
                    fileLabel.textContent = e.dataTransfer.files.length > 1
                      ? e.dataTransfer.files.length + ' files selected'
                      : e.dataTransfer.files[0].name;
                  }
                });
              }

              const uploadForm = document.getElementById('cmc-upload-form');
              const uploadMsg = document.getElementById('cmc-upload-msg');
              uploadForm.addEventListener('submit', async e => {
                e.preventDefault();
                const btn = uploadForm.querySelector('button[type="submit"]');
                setBtnLoading(btn, true, 'Uploading...');
                const fd = new FormData(uploadForm);
                fd.append('action', 'cmc_portal_upload');
                fd.append('nonce', nonce);
                try {
                  const res = await fetch(ajaxUrl, { method: 'POST', body: fd });
                  const json = await res.json();
                  uploadMsg.textContent = json.data ? json.data.message : 'Error';
                  uploadMsg.className = 'cmc-p-msg ' + (json.success ? 'ok' : 'err');
                  if (json.success) {
                    setTimeout(() => window.location.reload(), 600);
                    return;
                  }
                } catch (err) {
                  uploadMsg.textContent = 'Upload failed. Please try again.';
                  uploadMsg.className = 'cmc-p-msg err';
                }
                setBtnLoading(btn, false);
              });

              document.getElementById('cmc-mark-read-btn').addEventListener('click', async function() {
                setBtnLoading(this, true, 'Updating...');
                const fd = new FormData();
                fd.append('action', 'cmc_portal_mark_notif_read');
                fd.append('nonce', nonce);
                await fetch(ajaxUrl, { method: 'POST', body: fd });
                await loadData();
                setBtnLoading(this, false);
              });
            } else {
              const revModal = document.getElementById('cmc-review-modal');
              document.getElementById('cmc-close-review').addEventListener('click', () => revModal.classList.remove('open'));
              document.getElementById('cmc-review-form').addEventListener('submit', async e => {
                e.preventDefault();
                const btn = e.target.querySelector('button[type="submit"]');
                setBtnLoading(btn, true, 'Submitting...');
                const fd = new FormData(e.target);
                fd.append('action', 'cmc_portal_review');
                fd.append('nonce', nonce);
                await fetch(ajaxUrl, { method: 'POST', body: fd });
                setBtnLoading(btn, false);
                revModal.classList.remove('open');
                const docModal = document.getElementById('cmc-doc-modal');
            const closeDocModal = document.getElementById('cmc-close-doc-modal');
            if (closeDocModal) closeDocModal.addEventListener('click', () => docModal.classList.remove('open'));

            window.cmcOpenDocModal = function(id) {
              const d = allDocs.find(x => Number(x.id) === Number(id));
              if (!d) return;
              const filesList = (d.files && d.files.length) ? d.files : [{ file_name: d.file_name, view_url: d.view_url, download_url: d.download_url }];
              const filesHtml = filesList.map(function(f, idx) {
                return '<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;margin-bottom:8px;flex-wrap:wrap;">' +
                  '<span style="font-size:13px;font-weight:600;color:#0f172a;word-break:break-all;">' + (idx + 1) + '. ' + esc(f.file_name) + '</span>' +
                  '<div class="cmc-p-actions">' +
                    '<a class="cmc-p-sm-btn" href="' + f.view_url + '" target="_blank">View</a>' +
                    '<a class="cmc-p-sm-btn" href="' + f.download_url + '">Download</a>' +
                  '</div>' +
                '</div>';
              }).join('');
              const body = document.getElementById('cmc-doc-modal-body');
              body.innerHTML =
                '<div style="margin-bottom:14px;"><span class="cmc-status cmc-status-' + esc(d.status) + '">' + esc(d.status) + '</span></div>' +
                '<h3 style="margin:0 0 6px;color:#1E3F70;font-size:20px;">' + esc(d.title) + '</h3>' +
                '<div style="font-size:13px;color:#64748b;margin-bottom:16px;">Uploaded: ' + esc(d.created_at) + ' &bull; ' + filesList.length + ' file(s)</div>' +
                (isCeo ? '<div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:12px;margin-bottom:14px;font-size:13px;"><strong>Client:</strong> ' + esc(d.user_name) + ' (' + esc(d.user_email) + ')<br><strong>Phone:</strong> ' + esc(d.user_phone || '—') + '</div>' : '') +
                '<div style="margin-bottom:14px;"><div style="font-size:12px;font-weight:700;color:#64748b;text-transform:uppercase;margin-bottom:4px;">Purpose / Reason</div><div style="font-size:14px;color:#0f172a;background:#f8fafc;padding:12px;border-radius:10px;border:1px solid #e2e8f0;white-space:pre-wrap;">' + esc(d.purpose) + '</div></div>' +
                '<div style="margin-bottom:14px;"><div style="font-size:12px;font-weight:700;color:#64748b;text-transform:uppercase;margin-bottom:4px;">CEO Feedback</div><div style="font-size:14px;color:#0f172a;background:#f8fafc;padding:12px;border-radius:10px;border:1px solid #e2e8f0;">' + esc(d.ceo_note || 'No feedback yet.') + '</div></div>' +
                '<div style="margin-bottom:' + (isCeo ? '16px' : '0') + ';"><div style="font-size:12px;font-weight:700;color:#64748b;text-transform:uppercase;margin-bottom:6px;">Attached Files (' + filesList.length + ')</div>' + filesHtml + '</div>' +
                (isCeo ? '<div style="border-top:1px solid #e2e8f0;padding-top:16px;display:flex;gap:8px;flex-wrap:wrap;">' +
                  '<button type="button" class="cmc-p-sm-btn cmc-p-sm-approve" onclick="docModalCloseAndReview(' + d.id + ', \'approved\')">Approve</button>' +
                  '<button type="button" class="cmc-p-sm-btn cmc-p-sm-disapprove" onclick="docModalCloseAndReview(' + d.id + ', \'disapproved\')">Disapprove</button>' +
                  '<button type="button" class="cmc-p-sm-btn" style="color:#dc2626;border-color:#fecaca;" onclick="window.cmcDeleteDoc(' + d.id + ', this)">Delete Document</button>' +
                '</div>' : '');
              docModal.classList.add('open');
            };

            window.docModalCloseAndReview = function(id, status) {
              docModal.classList.remove('open');
              window.cmcOpenReview(id, status);
            };

            loadData();
            setInterval(loadData, 15000);
              });
            }

            function esc(str) {
              const d = document.createElement('div');
              d.textContent = str || '';
              return d.innerHTML;
            }

            function renderDocs() {
              const q = (document.getElementById('cmc-search-docs').value || '').toLowerCase();
              const st = document.getElementById('cmc-filter-status').value;
              const filtered = allDocs.filter(d => {
                const matchStatus = (st === 'all' || d.status === st);
                const hay = (d.title + ' ' + d.purpose + ' ' + (d.user_name || '') + ' ' + (d.user_email || '')).toLowerCase();
                return matchStatus && (!q || hay.includes(q));
              });

              const tbody = document.getElementById('cmc-docs-tbody');
              if (!filtered.length) {
                tbody.innerHTML = '<tr><td colspan="' + (isCeo ? 4 : 3) + '" style="text-align:center;color:#64748b;padding:32px;">No matching documents found.</td></tr>';
                return;
              }
              tbody.innerHTML = filtered.map(function(d) {
                const fileSub = (d.files && d.files.length > 1) ? (d.files.length + ' attached files') : esc(d.file_name);
                return '<tr style="cursor:pointer;" onclick="window.cmcOpenDocModal(' + d.id + ')">' +
                  (isCeo ? '<td data-label="Client"><strong>' + esc(d.user_name) + '</strong><br><small style="color:#64748b;">' + esc(d.user_email) + '</small></td>' : '') +
                  '<td data-label="Document"><strong>' + esc(d.title) + '</strong><br><small style="color:#64748b;">' + fileSub + '</small></td>' +
                  '<td data-label="Status"><span class="cmc-status cmc-status-' + esc(d.status) + '">' + esc(d.status) + '</span></td>' +
                  '<td data-label="Details"><button type="button" class="cmc-p-sm-btn" onclick="event.stopPropagation();window.cmcOpenDocModal(' + d.id + ')">' + (isCeo ? 'Review' : 'View Details') + '</button></td>' +
                '</tr>';
              }).join('');
            }

            document.getElementById('cmc-search-docs').addEventListener('input', renderDocs);
            document.getElementById('cmc-filter-status').addEventListener('change', renderDocs);

            async function loadData() {
              const fd = new FormData();
              fd.append('action', 'cmc_portal_get_data');
              fd.append('nonce', nonce);
              const res = await fetch(ajaxUrl, { method: 'POST', body: fd });
              const json = await res.json();
              if (!json.success) return;

              allDocs = json.data.documents || [];
              document.getElementById('kpi-total').textContent = allDocs.length;
              document.getElementById('kpi-pending').textContent = allDocs.filter(d => d.status === 'pending').length;
              document.getElementById('kpi-seen').textContent = allDocs.filter(d => d.status === 'seen').length;
              document.getElementById('kpi-approved').textContent = allDocs.filter(d => d.status === 'approved').length;
              document.getElementById('kpi-disapproved').textContent = allDocs.filter(d => d.status === 'disapproved').length;

              renderDocs();

              if (isCeo) {
                allUsers = json.data.users || [];
                const uCount = document.getElementById('cmc-users-count');
                if (uCount) uCount.textContent = allUsers.length;
                const uTbody = document.getElementById('cmc-users-tbody');
                if (uTbody) {
                  uTbody.innerHTML = !allUsers.length
                    ? '<tr><td colspan="6" style="text-align:center;color:#64748b;padding:32px;">No registered portal users yet.</td></tr>'
                    : allUsers.map(function(u) {
                        return '<tr>' +
                          '<td data-label="Name"><strong>' + esc(u.name) + '</strong></td>' +
                          '<td data-label="Email">' + esc(u.email) + '</td>' +
                          '<td data-label="Phone">' + esc(u.phone || '—') + '</td>' +
                          '<td data-label="Registered">' + esc(u.registered) + '</td>' +
                          '<td data-label="Documents"><strong>' + esc(String(u.doc_count)) + '</strong></td>' +
                          '<td data-label="Actions"><button type="button" class="cmc-p-sm-btn" style="color:#dc2626;border-color:#fecaca;" onclick="window.cmcDeleteUser(' + u.id + ', this)">Delete User</button></td>' +
                        '</tr>';
                      }).join('');
                }
              }

              if (!isCeo) {
                const notifs = json.data.notifications || [];
                const unread = notifs.filter(n => n.is_read == 0).length;
                const dot = document.getElementById('cmc-notif-count');
                dot.textContent = unread;
                dot.style.display = unread > 0 ? 'inline-block' : 'none';
                const nList = document.getElementById('cmc-notifs-list');
                nList.innerHTML = !notifs.length
                  ? '<p style="color:#64748b;">No notifications yet.</p>'
                  : notifs.map(function(n) {
                      return '<div style="padding:14px;border-bottom:1px solid #f1f5f9;border-radius:8px;margin-bottom:6px;background:' + ((n.is_read == 0) ? '#eff6ff' : '#fff') + ';">' +
                        '<div style="font-size:14px;color:#0f172a;font-weight:' + ((n.is_read == 0) ? '600' : '400') + ';">' + esc(n.message) + '</div>' +
                        '<small style="color:#64748b;">' + esc(n.created_at) + '</small>' +
                      '</div>';
                    }).join('');
              }
            }

            window.cmcOpenReview = function(id, status) {
              document.getElementById('cmc-review-doc-id').value = id;
              document.getElementById('cmc-review-status').value = status;
              document.getElementById('cmc-review-title').textContent = (status === 'approved' ? 'Approve Document' : 'Disapprove Document');
              document.getElementById('cmc-review-note').value = '';
              document.getElementById('cmc-review-modal').classList.add('open');
            };

            window.cmcDeleteDoc = async function(id, btn) {
              if (!confirm('Are you sure you want to permanently delete this document?')) return;
              setBtnLoading(btn, true, 'Deleting...');
              try {
                const fd = new FormData();
                fd.append('action', 'cmc_portal_delete_doc');
                fd.append('nonce', nonce);
                fd.append('doc_id', id);
                await fetch(ajaxUrl, { method: 'POST', body: fd });
                if (docModal) docModal.classList.remove('open');
                await loadData();
              } finally {
                setBtnLoading(btn, false);
              }
            };

            const docModal = document.getElementById('cmc-doc-modal');
            const closeDocModal = document.getElementById('cmc-close-doc-modal');
            if (closeDocModal) closeDocModal.addEventListener('click', () => docModal.classList.remove('open'));

            window.cmcOpenDocModal = function(id) {
              const d = allDocs.find(x => Number(x.id) === Number(id));
              if (!d) return;
              const filesList = (d.files && d.files.length) ? d.files : [{ file_name: d.file_name, view_url: d.view_url, download_url: d.download_url }];
              const filesHtml = filesList.map(function(f, idx) {
                return '<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;margin-bottom:8px;flex-wrap:wrap;">' +
                  '<span style="font-size:13px;font-weight:600;color:#0f172a;word-break:break-all;">' + (idx + 1) + '. ' + esc(f.file_name) + '</span>' +
                  '<div class="cmc-p-actions">' +
                    '<a class="cmc-p-sm-btn" href="' + f.view_url + '" target="_blank">View</a>' +
                    '<a class="cmc-p-sm-btn" href="' + f.download_url + '">Download</a>' +
                  '</div>' +
                '</div>';
              }).join('');
              const body = document.getElementById('cmc-doc-modal-body');
              body.innerHTML =
                '<div style="margin-bottom:14px;"><span class="cmc-status cmc-status-' + esc(d.status) + '">' + esc(d.status) + '</span></div>' +
                '<h3 style="margin:0 0 6px;color:#1E3F70;font-size:20px;">' + esc(d.title) + '</h3>' +
                '<div style="font-size:13px;color:#64748b;margin-bottom:16px;">Uploaded: ' + esc(d.created_at) + ' &bull; ' + filesList.length + ' file(s)</div>' +
                (isCeo ? '<div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:12px;margin-bottom:14px;font-size:13px;"><strong>Client:</strong> ' + esc(d.user_name) + ' (' + esc(d.user_email) + ')<br><strong>Phone:</strong> ' + esc(d.user_phone || '—') + '</div>' : '') +
                '<div style="margin-bottom:14px;"><div style="font-size:12px;font-weight:700;color:#64748b;text-transform:uppercase;margin-bottom:4px;">Purpose / Reason</div><div style="font-size:14px;color:#0f172a;background:#f8fafc;padding:12px;border-radius:10px;border:1px solid #e2e8f0;white-space:pre-wrap;">' + esc(d.purpose) + '</div></div>' +
                '<div style="margin-bottom:14px;"><div style="font-size:12px;font-weight:700;color:#64748b;text-transform:uppercase;margin-bottom:4px;">CEO Feedback</div><div style="font-size:14px;color:#0f172a;background:#f8fafc;padding:12px;border-radius:10px;border:1px solid #e2e8f0;">' + esc(d.ceo_note || 'No feedback yet.') + '</div></div>' +
                '<div style="margin-bottom:' + (isCeo ? '16px' : '0') + ';"><div style="font-size:12px;font-weight:700;color:#64748b;text-transform:uppercase;margin-bottom:6px;">Attached Files (' + filesList.length + ')</div>' + filesHtml + '</div>' +
                (isCeo ? '<div style="border-top:1px solid #e2e8f0;padding-top:16px;display:flex;gap:8px;flex-wrap:wrap;">' +
                  '<button type="button" class="cmc-p-sm-btn cmc-p-sm-approve" onclick="docModalCloseAndReview(' + d.id + ', \'approved\')">Approve</button>' +
                  '<button type="button" class="cmc-p-sm-btn cmc-p-sm-disapprove" onclick="docModalCloseAndReview(' + d.id + ', \'disapproved\')">Disapprove</button>' +
                  '<button type="button" class="cmc-p-sm-btn" style="color:#dc2626;border-color:#fecaca;" onclick="window.cmcDeleteDoc(' + d.id + ', this)">Delete Document</button>' +
                '</div>' : '');
              docModal.classList.add('open');
            };

            window.docModalCloseAndReview = function(id, status) {
              docModal.classList.remove('open');
              window.cmcOpenReview(id, status);
            };

            loadData();
            setInterval(loadData, 15000);
            };

            window.cmcDeleteUser = async function(uid, btn) {
              if (!confirm('Are you sure you want to delete this user and all their uploaded documents?')) return;
              setBtnLoading(btn, true, 'Deleting...');
              const fd = new FormData();
              fd.append('action', 'cmc_portal_delete_user');
              fd.append('nonce', nonce);
              fd.append('user_id', uid);
              await fetch(ajaxUrl, { method: 'POST', body: fd });
              const docModal = document.getElementById('cmc-doc-modal');
            const closeDocModal = document.getElementById('cmc-close-doc-modal');
            if (closeDocModal) closeDocModal.addEventListener('click', () => docModal.classList.remove('open'));

            window.cmcOpenDocModal = function(id) {
              const d = allDocs.find(x => Number(x.id) === Number(id));
              if (!d) return;
              const filesList = (d.files && d.files.length) ? d.files : [{ file_name: d.file_name, view_url: d.view_url, download_url: d.download_url }];
              const filesHtml = filesList.map(function(f, idx) {
                return '<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;margin-bottom:8px;flex-wrap:wrap;">' +
                  '<span style="font-size:13px;font-weight:600;color:#0f172a;word-break:break-all;">' + (idx + 1) + '. ' + esc(f.file_name) + '</span>' +
                  '<div class="cmc-p-actions">' +
                    '<a class="cmc-p-sm-btn" href="' + f.view_url + '" target="_blank">View</a>' +
                    '<a class="cmc-p-sm-btn" href="' + f.download_url + '">Download</a>' +
                  '</div>' +
                '</div>';
              }).join('');
              const body = document.getElementById('cmc-doc-modal-body');
              body.innerHTML =
                '<div style="margin-bottom:14px;"><span class="cmc-status cmc-status-' + esc(d.status) + '">' + esc(d.status) + '</span></div>' +
                '<h3 style="margin:0 0 6px;color:#1E3F70;font-size:20px;">' + esc(d.title) + '</h3>' +
                '<div style="font-size:13px;color:#64748b;margin-bottom:16px;">Uploaded: ' + esc(d.created_at) + ' &bull; ' + filesList.length + ' file(s)</div>' +
                (isCeo ? '<div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:12px;margin-bottom:14px;font-size:13px;"><strong>Client:</strong> ' + esc(d.user_name) + ' (' + esc(d.user_email) + ')<br><strong>Phone:</strong> ' + esc(d.user_phone || '—') + '</div>' : '') +
                '<div style="margin-bottom:14px;"><div style="font-size:12px;font-weight:700;color:#64748b;text-transform:uppercase;margin-bottom:4px;">Purpose / Reason</div><div style="font-size:14px;color:#0f172a;background:#f8fafc;padding:12px;border-radius:10px;border:1px solid #e2e8f0;white-space:pre-wrap;">' + esc(d.purpose) + '</div></div>' +
                '<div style="margin-bottom:14px;"><div style="font-size:12px;font-weight:700;color:#64748b;text-transform:uppercase;margin-bottom:4px;">CEO Feedback</div><div style="font-size:14px;color:#0f172a;background:#f8fafc;padding:12px;border-radius:10px;border:1px solid #e2e8f0;">' + esc(d.ceo_note || 'No feedback yet.') + '</div></div>' +
                '<div style="margin-bottom:' + (isCeo ? '16px' : '0') + ';"><div style="font-size:12px;font-weight:700;color:#64748b;text-transform:uppercase;margin-bottom:6px;">Attached Files (' + filesList.length + ')</div>' + filesHtml + '</div>' +
                (isCeo ? '<div style="border-top:1px solid #e2e8f0;padding-top:16px;display:flex;gap:8px;flex-wrap:wrap;">' +
                  '<button type="button" class="cmc-p-sm-btn cmc-p-sm-approve" onclick="docModalCloseAndReview(' + d.id + ', \'approved\')">Approve</button>' +
                  '<button type="button" class="cmc-p-sm-btn cmc-p-sm-disapprove" onclick="docModalCloseAndReview(' + d.id + ', \'disapproved\')">Disapprove</button>' +
                  '<button type="button" class="cmc-p-sm-btn" style="color:#dc2626;border-color:#fecaca;" onclick="window.cmcDeleteDoc(' + d.id + ', this)">Delete Document</button>' +
                '</div>' : '');
              docModal.classList.add('open');
            };

            window.docModalCloseAndReview = function(id, status) {
              docModal.classList.remove('open');
              window.cmcOpenReview(id, status);
            };

            loadData();
            setInterval(loadData, 15000);
            };

            const docModal = document.getElementById('cmc-doc-modal');
            const closeDocModal = document.getElementById('cmc-close-doc-modal');
            if (closeDocModal) closeDocModal.addEventListener('click', () => docModal.classList.remove('open'));

            window.cmcOpenDocModal = function(id) {
              const d = allDocs.find(x => Number(x.id) === Number(id));
              if (!d) return;
              const filesList = (d.files && d.files.length) ? d.files : [{ file_name: d.file_name, view_url: d.view_url, download_url: d.download_url }];
              const filesHtml = filesList.map(function(f, idx) {
                return '<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;margin-bottom:8px;flex-wrap:wrap;">' +
                  '<span style="font-size:13px;font-weight:600;color:#0f172a;word-break:break-all;">' + (idx + 1) + '. ' + esc(f.file_name) + '</span>' +
                  '<div class="cmc-p-actions">' +
                    '<a class="cmc-p-sm-btn" href="' + f.view_url + '" target="_blank">View</a>' +
                    '<a class="cmc-p-sm-btn" href="' + f.download_url + '">Download</a>' +
                  '</div>' +
                '</div>';
              }).join('');
              const body = document.getElementById('cmc-doc-modal-body');
              body.innerHTML =
                '<div style="margin-bottom:14px;"><span class="cmc-status cmc-status-' + esc(d.status) + '">' + esc(d.status) + '</span></div>' +
                '<h3 style="margin:0 0 6px;color:#1E3F70;font-size:20px;">' + esc(d.title) + '</h3>' +
                '<div style="font-size:13px;color:#64748b;margin-bottom:16px;">Uploaded: ' + esc(d.created_at) + ' &bull; ' + filesList.length + ' file(s)</div>' +
                (isCeo ? '<div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:12px;margin-bottom:14px;font-size:13px;"><strong>Client:</strong> ' + esc(d.user_name) + ' (' + esc(d.user_email) + ')<br><strong>Phone:</strong> ' + esc(d.user_phone || '—') + '</div>' : '') +
                '<div style="margin-bottom:14px;"><div style="font-size:12px;font-weight:700;color:#64748b;text-transform:uppercase;margin-bottom:4px;">Purpose / Reason</div><div style="font-size:14px;color:#0f172a;background:#f8fafc;padding:12px;border-radius:10px;border:1px solid #e2e8f0;white-space:pre-wrap;">' + esc(d.purpose) + '</div></div>' +
                '<div style="margin-bottom:14px;"><div style="font-size:12px;font-weight:700;color:#64748b;text-transform:uppercase;margin-bottom:4px;">CEO Feedback</div><div style="font-size:14px;color:#0f172a;background:#f8fafc;padding:12px;border-radius:10px;border:1px solid #e2e8f0;">' + esc(d.ceo_note || 'No feedback yet.') + '</div></div>' +
                '<div style="margin-bottom:' + (isCeo ? '16px' : '0') + ';"><div style="font-size:12px;font-weight:700;color:#64748b;text-transform:uppercase;margin-bottom:6px;">Attached Files (' + filesList.length + ')</div>' + filesHtml + '</div>' +
                (isCeo ? '<div style="border-top:1px solid #e2e8f0;padding-top:16px;display:flex;gap:8px;flex-wrap:wrap;">' +
                  '<button type="button" class="cmc-p-sm-btn cmc-p-sm-approve" onclick="docModalCloseAndReview(' + d.id + ', \'approved\')">Approve</button>' +
                  '<button type="button" class="cmc-p-sm-btn cmc-p-sm-disapprove" onclick="docModalCloseAndReview(' + d.id + ', \'disapproved\')">Disapprove</button>' +
                  '<button type="button" class="cmc-p-sm-btn" style="color:#dc2626;border-color:#fecaca;" onclick="window.cmcDeleteDoc(' + d.id + ', this)">Delete Document</button>' +
                '</div>' : '');
              docModal.classList.add('open');
            };

            window.docModalCloseAndReview = function(id, status) {
              docModal.classList.remove('open');
              window.cmcOpenReview(id, status);
            };

            loadData();
            setInterval(loadData, 15000);
          })();
          </script>
        </div>
        <?php
        return ob_get_clean();
    }
}

CMC_Document_Portal::get_instance();
