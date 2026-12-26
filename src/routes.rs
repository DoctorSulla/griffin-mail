use crate::{AppState, default_route_handlers, email_route_handlers, setup_route_handlers};
use axum::{
    Router,
    routing::{delete, get, patch, post},
};
use std::sync::Arc;

pub fn get_protected_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/account/verifyEmail",
            post(default_route_handlers::verify_email),
        )
        .route(
            "/account/changePassword",
            patch(default_route_handlers::change_password),
        )
        .route("/account/profile", get(default_route_handlers::get_profile))
        .route("/account/logout", post(default_route_handlers::logout))
        .route(
            "/account/verificationEmail",
            post(default_route_handlers::resend_verification_email),
        )
}

pub fn get_email_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/email/lists", post(email_route_handlers::create_list))
        .route("/email/lists", get(email_route_handlers::get_lists))
        .route(
            "/email/lists/{id}",
            get(email_route_handlers::get_list_by_id),
        )
        .route(
            "/email/recipients",
            post(email_route_handlers::add_recipients),
        )
        .route(
            "/email/recipients",
            get(email_route_handlers::get_recipients),
        )
        .route(
            "/email/recipients/{email}",
            delete(email_route_handlers::delete_recipient),
        )
        .route(
            "/email/lists/{id}",
            post(email_route_handlers::send_email_to_list),
        )
        .route(
            "/email/lists/{id}/recipients",
            delete(email_route_handlers::delete_from_list),
        )
        .route(
            "/email/lists/{id}/recipients",
            post(email_route_handlers::add_to_list),
        )
        .route(
            "/email/lists/{id}/recipients/available",
            get(email_route_handlers::get_available_recipients),
        )
        .route(
            "/email/lists/{id}",
            delete(email_route_handlers::delete_list),
        )
        .route(
            "/email/lists/{id}/permissions",
            get(email_route_handlers::get_list_permissions),
        )
        .route(
            "/email/lists/{id}/permissions",
            post(email_route_handlers::add_list_permissions),
        )
        .route(
            "/email/lists/{id}/permissions",
            delete(email_route_handlers::delete_list_permissions),
        )
        .route(
            "/email/users/emails",
            get(email_route_handlers::get_user_emails),
        )
        .route(
            "/email/users/permissions",
            post(email_route_handlers::add_global_permissions),
        )
        .route(
            "/email/users/permissions",
            delete(email_route_handlers::delete_global_permissions),
        )
        .route("/email/mdToHtml", post(email_route_handlers::md_to_html))
        .route("/email/templates", get(email_route_handlers::get_templates))
        .route("/email/tld", get(email_route_handlers::get_email_tld))
        .route(
            "/email/s3_upload_details",
            get(email_route_handlers::get_s3_upload_details),
        )
        .route("/email/media", get(email_route_handlers::get_media))
        .route("/email/media_url", get(email_route_handlers::get_media_url))
        .route(
            "/email/media/{*name}",
            delete(email_route_handlers::delete_media),
        )
}

pub fn get_open_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/account/register", post(default_route_handlers::register))
        .route("/account/login", post(default_route_handlers::login))
        .route(
            "/account/login/google",
            post(default_route_handlers::google_login),
        )
        .route(
            "/account/resetPassword",
            post(default_route_handlers::password_reset_initiate),
        )
        .route(
            "/account/resetPassword",
            patch(default_route_handlers::password_reset_complete),
        )
        .route("/healthCheck", get(default_route_handlers::health_check))
        .route("/stats", get(default_route_handlers::get_instance_stats))
        .route("/nonce", get(default_route_handlers::get_nonce))
        .route("/setup", get(setup_route_handlers::get_setup_status))
        .route(
            "/setup/administrator",
            post(setup_route_handlers::create_administrator),
        )
        .route(
            "/email/unsubscribe",
            post(email_route_handlers::unsubscribe),
        )
}
