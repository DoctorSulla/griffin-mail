use crate::default_route_handlers::{AppError, ErrorList};
use aws_credential_types::provider::ProvideCredentials;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use s3_signed_post::{Region, Service, SigningContext};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{collections::BTreeMap, sync::Arc};
use tracing::{Level, event};

use crate::{
    config::{AppState, MediaConfig},
    user::{User, VerifiedEmailUser},
    utilities::{Email, send_email},
};

enum ListPermission {
    _Read,
    Write,
    Send,
    ChangePermission,
}

impl From<ListPermission> for String {
    fn from(permission: ListPermission) -> Self {
        match permission {
            ListPermission::_Read => "read".to_string(),
            ListPermission::Write => "write".to_string(),
            ListPermission::Send => "send".to_string(),
            ListPermission::ChangePermission => "change_permission".to_string(),
        }
    }
}

enum GlobalPermission {
    ManageList,
    ManageRecipient,
    ChangePermission,
    ManageMedia,
}

impl From<GlobalPermission> for String {
    fn from(permission: GlobalPermission) -> Self {
        match permission {
            GlobalPermission::ManageList => "manage_list".to_string(),
            GlobalPermission::ManageRecipient => "manage_recipient".to_string(),
            GlobalPermission::ChangePermission => "change_permission".to_string(),
            GlobalPermission::ManageMedia => "manage_media".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, sqlx::FromRow)]
pub struct Template {
    id: i32,
    html: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct EmailTemplate {
    pub id: i32,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UnsubscribeRequest {
    unsubscribe_text: String,
    unsubscribe_signature: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NewList {
    name: String,
    description: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct List {
    id: i32,
    name: String,
    description: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NewRecipient {
    email: String,
    name: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Recipient {
    id: i32,
    email: String,
    name: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ListWithRecipients {
    list: List,
    recipients: Vec<Recipient>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UserPermission {
    user_email: String,
    permission: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ListEmailRequest {
    pub subject: String,
    pub body: String,
    pub from: Option<String>,
    pub reply_to: Option<String>,
    pub template_id: Option<i32>
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EmailPreview {
    pub html: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct S3UploadDetails {
    pub upload_url: Option<String>,
    pub post_fields: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Markdown {
    pub markdown: String,
    #[serde(default)]
    pub template_id: Option<i32>,
}

fn log_permission_denied(
    user: &User,
    operation: &str,
    required_permission: &str,
    list_id: Option<i32>,
) {
    event!(
        Level::WARN,
        user_email = %user.email,
        operation,
        required_permission,
        ?list_id,
        "Permission denied"
    );
}

#[derive(Serialize, Deserialize, Debug)]
pub struct EmailTld {
    tld: String,
}

async fn user_has_list_permission(
    user: &User,
    state: Arc<AppState>,
    list_id: i32,
    permission: ListPermission,
) -> bool {
    let result = sqlx::query_scalar!(
        "SELECT EXISTS(SELECT 1 FROM list_user_permissions WHERE list_id = $1 AND user_email = $2 AND permission = $3)",
        list_id,
        user.email,
        String::from(permission)
    )
    .fetch_one(&state.db_connection_pool)
    .await;

    matches!(result, Ok(Some(true)))
}

async fn user_has_global_permission(
    user: &User,
    state: Arc<AppState>,
    permission: GlobalPermission,
) -> bool {
    let result = sqlx::query_scalar!(
        "SELECT EXISTS(SELECT 1 FROM global_user_permissions WHERE user_email = $1 AND permission = $2)",
        user.email,
        String::from(permission)
    )
    .fetch_one(&state.db_connection_pool)
    .await;

    matches!(result, Ok(Some(true)))
}

async fn user_can_change_permissions(user: &User, state: Arc<AppState>) -> bool {
    if user_has_global_permission(user, state.clone(), GlobalPermission::ChangePermission).await {
        return true;
    }

    let result = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM list_user_permissions WHERE user_email = $1 AND permission = $2)",
    )
    .bind(&user.email)
    .bind(String::from(ListPermission::ChangePermission))
    .fetch_one(&state.db_connection_pool)
    .await;

    matches!(result, Ok(true))
}

/// Get all registered user emails for users allowed to change global or list permissions.
pub async fn get_user_emails(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
) -> Result<Json<Vec<String>>, AppError> {
    if !user_can_change_permissions(&user, state.clone()).await {
        log_permission_denied(&user, "get_user_emails", "change_permission", None);
        return Err(ErrorList::NoChangePermission.into());
    }

    let emails = sqlx::query_scalar::<_, String>("SELECT email FROM users ORDER BY email")
        .fetch_all(&state.db_connection_pool)
        .await?;

    Ok(Json(emails))
}

/// Add a new recipient who can then later be added to other lists
pub async fn add_recipients(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Json(new_recipients): Json<Vec<NewRecipient>>,
) -> Result<impl IntoResponse, AppError> {
    if !user_has_global_permission(&user, state.clone(), GlobalPermission::ManageRecipient).await {
        log_permission_denied(&user, "add_recipients", "global:manage_recipient", None);
        return Err(ErrorList::NoManageRecipientPermission.into());
    }

    let user_names = new_recipients
        .iter()
        .map(|f| f.name.clone())
        .collect::<Vec<_>>();
    let user_emails = new_recipients
        .iter()
        .map(|f| f.email.clone())
        .collect::<Vec<_>>();

    let result = sqlx::query!(
        "INSERT INTO recipients (name,email)
            SELECT name,email FROM UNNEST($1::text[], $2::text[]) AS t(name, email) ON CONFLICT (email) DO NOTHING",
        &user_names,
        &user_emails
    )
    .execute(&state.db_connection_pool)
    .await?;
    event!(
        Level::INFO,
        user_email = %user.email,
        requested_count = new_recipients.len(),
        inserted_count = result.rows_affected(),
        "Recipients added"
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Get all recipients for users who are allowed to manage the recipient directory.
pub async fn get_recipients(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
) -> Result<Json<Vec<Recipient>>, AppError> {
    if !user_has_global_permission(&user, state.clone(), GlobalPermission::ManageRecipient).await {
        log_permission_denied(&user, "get_recipients", "global:manage_recipient", None);
        return Err(ErrorList::NoManageRecipientPermission.into());
    }

    let recipients = sqlx::query_as!(
        Recipient,
        "SELECT id, name, email FROM recipients ORDER BY name, email"
    )
    .fetch_all(&state.db_connection_pool)
    .await?;

    Ok(Json(recipients))
}

pub async fn delete_recipient(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Path(recipient_email): Path<String>,
) -> Result<StatusCode, AppError> {
    if !user_has_global_permission(&user, state.clone(), GlobalPermission::ManageRecipient).await {
        log_permission_denied(&user, "delete_recipient", "global:manage_recipient", None);
        return Err(ErrorList::NoManageRecipientPermission.into());
    }
    let result = sqlx::query!("DELETE FROM recipients WHERE email = $1", &recipient_email)
        .execute(&state.db_connection_pool)
        .await?;
    event!(
        Level::INFO,
        user_email = %user.email,
        recipient_email,
        deleted_count = result.rows_affected(),
        "Recipient deleted"
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Get lists that the user has read permission for
pub async fn get_lists(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
) -> Result<Json<Vec<List>>, AppError> {
    let lists = sqlx::query_as!(List, "SELECT id, name, description FROM LISTS WHERE id IN (SELECT list_id FROM list_user_permissions WHERE user_email = $1 and permission = $2)",user.email, "read")
        .fetch_all(&state.db_connection_pool) .await?;

    Ok(Json(lists))
}

/// Create a new empty list
pub async fn create_list(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Json(create_list): Json<NewList>,
) -> Result<Json<List>, AppError> {
    if !user_has_global_permission(&user, state.clone(), GlobalPermission::ManageList).await {
        log_permission_denied(&user, "create_list", "global:manage_list", None);
        return Err(ErrorList::NoManageListPermission.into());
    }

    let mut tx = state.db_connection_pool.begin().await?;

    let id: i32 = sqlx::query_scalar!(
        "INSERT INTO lists (name, description) VALUES ($1, $2) RETURNING id",
        create_list.name,
        create_list.description
    )
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query!(
        "INSERT INTO list_user_permissions (list_id, user_email, permission) VALUES ($1, $2, 'read'), ($1, $2, 'write'), ($1, $2, 'send'), ($1, $2, 'change_permission')",
        id,
        &user.email
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    event!(
        Level::INFO,
        user_email = %user.email,
        list_id = id,
        list_name = %create_list.name,
        "List created"
    );

    Ok(Json(List {
        id,
        name: create_list.name,
        description: create_list.description,
    }))
}

pub async fn get_list_by_id(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Path(id): Path<i32>,
) -> Result<Json<ListWithRecipients>, AppError> {
    let list = sqlx::query_as!(
        List,
        "SELECT id, name, description FROM LISTS WHERE id = $1 and id in (select list_id from list_user_permissions where permission = 'read' and user_email = $2)",
        id,
        &user.email
    )
    .fetch_optional(&state.db_connection_pool)
    .await?;
    let Some(list) = list else {
        log_permission_denied(&user, "get_list_by_id", "list:read", Some(id));
        return Err(ErrorList::ListNotFoundOrNoPermission.into());
    };

    let recipients = sqlx::query_as!(
        Recipient,
        "SELECT re.id,re.name, re.email FROM lists_to_recipients ltr JOIN recipients re ON ltr.recipient_id = re.id WHERE ltr.list_id = $1",
        id
    )
    .fetch_all(&state.db_connection_pool)
    .await?;

    Ok(Json(ListWithRecipients { list, recipients }))
}

fn generate_unsubscribe_link(server_url: &str, email: &str, hmac_secret: &str) -> String {
    type HmacSha256 = Hmac<Sha256>;

    let expires = Timestamp::now().as_second() + (30 * 24 * 60 * 60); // 30 days
    let unsubscribe_text = format!("{}|{}", expires, email);

    let mut mac =
        HmacSha256::new_from_slice(hmac_secret.as_bytes()).expect("HMAC can take key of any size");
    mac.update(unsubscribe_text.as_bytes());

    let signature_bytes = mac.finalize().into_bytes();
    let unsubscribe_signature = hex::encode(signature_bytes);

    format!(
        "{}/unsubscribe?unsubscribe_text={}&unsubscribe_signature={}",
        server_url, unsubscribe_text, unsubscribe_signature
    )
}

fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

async fn load_template(pool: &sqlx::PgPool, template_id: Option<i32>) -> Option<Template> {
    let template_id = template_id?;
    match sqlx::query_as!(
        Template,
        "SELECT id,html FROM email_templates WHERE id = $1",
        template_id
    )
    .fetch_one(pool)
    .await
    {
        Ok(template) => Some(template),
        Err(error) => {
            event!(
                Level::WARN,
                template_id,
                error = ?error,
                "Failed to load email template; falling back to default layout"
            );
            None
        }
    }
}

fn render_email_body(
    body_html: &str,
    template: Option<&Template>,
    recipient_name: &str,
    unsubscribe_link: &str,
) -> String {
    let escaped_name = escape_html(recipient_name);
    let default_greeting = format!("<p>Hi {},</p>", escaped_name);
    let default_unsubscribe = format!(
        "<p><i>Don't want to receive these emails? Click <a href='{}'>here</a> to unsubscribe.</i></p>",
        unsubscribe_link
    );

    match template {
        Some(template) => {
            let has_name = template.html.contains("{$NAME}");
            let has_unsubscribe = template.html.contains("{$UNSUBSCRIBE_URL}");

            let mut inner_body = String::new();
            if !has_name {
                inner_body.push_str(&default_greeting);
            }
            inner_body.push_str(body_html);
            if !has_unsubscribe {
                inner_body.push_str(&default_unsubscribe);
            }

            template
                .html
                .replace("{$BODY}", &inner_body)
                .replace("{$NAME}", &escaped_name)
                .replace("{$UNSUBSCRIBE_URL}", unsubscribe_link)
        }
        None => format!("{}{}{}", default_greeting, body_html, default_unsubscribe),
    }
}

pub async fn get_templates(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<EmailTemplate>>, AppError> {
    let templates = sqlx::query_as::<_, EmailTemplate>(
        "SELECT id, name FROM email_templates ORDER BY name, id",
    )
    .fetch_all(&state.db_connection_pool)
    .await?;

    Ok(Json(templates))
}

pub async fn send_email_to_list(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Path(id): Path<i32>,
    Json(payload): Json<ListEmailRequest>,
) -> Result<StatusCode, AppError> {
    if user_has_list_permission(&user, state.clone(), id, ListPermission::Send).await {
        let recipients = sqlx::query_as!(
            Recipient,
            "SELECT re.id,re.name, re.email FROM lists_to_recipients ltr JOIN recipients re ON ltr.recipient_id = re.id WHERE ltr.list_id = $1",
            id
        )
        .fetch_all(&state.db_connection_pool)
        .await?;

        let from = match payload.from {
            Some(from) => format!("{}{}", from, state.config.get_email_domain()),
            None => state.config.get_no_reply_email(),
        };

        let reply_to = match payload.reply_to {
            Some(reply_to) => format!("{}{}", reply_to, state.config.get_email_domain()),
            None => state.config.get_no_reply_email(),
        };

        let server_url = state.config.server.server_url.clone();
        let hmac_secret = state.config.server.hmac_secret.clone().unwrap_or_default();

        if payload.body.len() > 100000 {
            return Err(ErrorList::MarkdownTooLong.into());
        }

        let body_html = markdown::to_html(&payload.body);
        let template = load_template(&state.db_connection_pool, payload.template_id).await;

        tokio::spawn(async move {
            for recipient in recipients {
                let Ok(permit) = state.email_token_bucket.acquire().await else {
                    event!(
                        Level::WARN,
                        "Email token bucket closed; stopping list send"
                    );
                    break;
                };
                let unsubscribe_link =
                    generate_unsubscribe_link(&server_url, &recipient.email, &hmac_secret);
                let body = render_email_body(
                    &body_html,
                    template.as_ref(),
                    &recipient.name,
                    &unsubscribe_link,
                );

                let email = Email {
                    to: recipient.email,
                    from: from.clone(),
                    subject: payload.subject.clone(),
                    body,
                    reply_to: Some(reply_to.clone()),
                };
                // TODO Currently if email sending fails this is logged but not retried or
                // surfaced to the user
                send_email(state.clone(), email).await.unwrap_or_else(|e| {
                    event!(Level::WARN, "Failed to send email due to {:?}", e);
                });
                permit.forget();
            }
            event!(Level::INFO, "Finished sending emails to list");
        });

        Ok(StatusCode::NO_CONTENT)
    } else {
        log_permission_denied(&user, "send_email_to_list", "list:send", Some(id));
        Err(ErrorList::Unauthorised.into())
    }
}

pub async fn delete_from_list(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Path(id): Path<i32>,
    Json(recipient_ids): Json<Vec<i32>>,
) -> Result<StatusCode, AppError> {
    if user_has_list_permission(&user, state.clone(), id, ListPermission::Write).await {
        let result = sqlx::query!(
            "DELETE FROM lists_to_recipients WHERE list_id = $1 AND recipient_id = ANY($2)",
            id,
            &recipient_ids
        )
        .execute(&state.db_connection_pool)
        .await?;
        event!(
            Level::INFO,
            user_email = %user.email,
            list_id = id,
            requested_count = recipient_ids.len(),
            deleted_count = result.rows_affected(),
            "Recipients removed from list"
        );
        Ok(StatusCode::NO_CONTENT)
    } else {
        log_permission_denied(&user, "delete_from_list", "list:write", Some(id));
        Err(ErrorList::NoWritePermission.into())
    }
}

pub async fn add_to_list(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Path(id): Path<i32>,
    Json(recipient_ids): Json<Vec<i32>>,
) -> Result<StatusCode, AppError> {
    if user_has_list_permission(&user, state.clone(), id, ListPermission::Write).await {
        let result = sqlx::query!(
            "INSERT INTO lists_to_recipients (list_id, recipient_id)
            SELECT $1,recipient_id FROM UNNEST($2::integer[]) AS t(recipient_id)
            ON CONFLICT (list_id, recipient_id) DO NOTHING",
            id,
            &recipient_ids
        )
        .execute(&state.db_connection_pool)
        .await?;
        event!(
            Level::INFO,
            user_email = %user.email,
            list_id = id,
            requested_count = recipient_ids.len(),
            inserted_count = result.rows_affected(),
            "Recipients added to list"
        );
        Ok(StatusCode::NO_CONTENT)
    } else {
        log_permission_denied(&user, "add_to_list", "list:write", Some(id));
        Err(ErrorList::NoWritePermission.into())
    }
}

/// Get recipients which can be added to a list.
pub async fn get_available_recipients(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Path(id): Path<i32>,
) -> Result<Json<Vec<Recipient>>, AppError> {
    if !user_has_list_permission(&user, state.clone(), id, ListPermission::Write).await {
        log_permission_denied(&user, "get_available_recipients", "list:write", Some(id));
        return Err(ErrorList::NoWritePermission.into());
    }

    let recipients = sqlx::query_as!(
        Recipient,
        "SELECT id, name, email FROM recipients
         WHERE id NOT IN (
             SELECT recipient_id FROM lists_to_recipients WHERE list_id = $1
         )
         ORDER BY name, email",
        id
    )
    .fetch_all(&state.db_connection_pool)
    .await?;

    Ok(Json(recipients))
}

pub async fn delete_list(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Path(id): Path<i32>,
) -> Result<StatusCode, AppError> {
    if user_has_global_permission(&user, state.clone(), GlobalPermission::ManageList).await {
        let result = sqlx::query!("DELETE FROM lists WHERE id = $1", id)
            .execute(&state.db_connection_pool)
            .await?;
        event!(
            Level::INFO,
            user_email = %user.email,
            list_id = id,
            deleted_count = result.rows_affected(),
            "List deleted"
        );
        Ok(StatusCode::NO_CONTENT)
    } else {
        log_permission_denied(&user, "delete_list", "global:manage_list", Some(id));
        Err(ErrorList::NoManageListPermission.into())
    }
}

pub async fn get_list_permissions(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Path(id): Path<i32>,
) -> Result<Json<Vec<UserPermission>>, AppError> {
    if !user_has_list_permission(&user, state.clone(), id, ListPermission::_Read).await {
        log_permission_denied(&user, "get_list_permissions", "list:read", Some(id));
        return Err(ErrorList::ListNotFoundOrNoPermission.into());
    }

    let permissions = sqlx::query_as!(
        UserPermission,
        "SELECT user_email, permission FROM list_user_permissions WHERE list_id = $1",
        id
    )
    .fetch_all(&state.db_connection_pool)
    .await?;

    Ok(Json(permissions))
}

pub async fn add_list_permissions(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Path(id): Path<i32>,
    Json(payload): Json<Vec<UserPermission>>,
) -> Result<StatusCode, AppError> {
    if user_has_list_permission(&user, state.clone(), id, ListPermission::ChangePermission).await {
        let user_emails = payload
            .iter()
            .map(|p| p.user_email.clone())
            .collect::<Vec<_>>();
        let permissions = payload
            .iter()
            .map(|p| p.permission.clone())
            .collect::<Vec<_>>();

        let result = sqlx::query!(
            "INSERT INTO list_user_permissions (list_id,user_email, permission)
            SELECT $1,user_email,permission FROM UNNEST($2::text[], $3::text[]) AS t(user_email, permission)",
            id,
            &user_emails,
            &permissions
        )
        .execute(&state.db_connection_pool)
        .await?;
        event!(
            Level::INFO,
            user_email = %user.email,
            list_id = id,
            changes = ?payload,
            inserted_count = result.rows_affected(),
            "List permissions granted"
        );
        Ok(StatusCode::NO_CONTENT)
    } else {
        log_permission_denied(
            &user,
            "add_list_permissions",
            "list:change_permission",
            Some(id),
        );
        Err(ErrorList::NoWritePermission.into())
    }
}

pub async fn delete_list_permissions(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Path(id): Path<i32>,
    Json(payload): Json<Vec<UserPermission>>,
) -> Result<StatusCode, AppError> {
    if user_has_list_permission(&user, state.clone(), id, ListPermission::ChangePermission).await {
        let user_emails = payload
            .iter()
            .map(|p| p.user_email.clone())
            .collect::<Vec<_>>();
        let permissions = payload
            .iter()
            .map(|p| p.permission.clone())
            .collect::<Vec<_>>();

        let result = sqlx::query!(
            "DELETE FROM list_user_permissions WHERE list_id = $1 AND (user_email,permission) IN((
            SELECT user_email,permission FROM UNNEST($2::text[], $3::text[]) AS t(user_email, permission)))",
            id,
            &user_emails,
            &permissions
        )
        .execute(&state.db_connection_pool)
        .await?;
        event!(
            Level::INFO,
            user_email = %user.email,
            list_id = id,
            changes = ?payload,
            deleted_count = result.rows_affected(),
            "List permissions revoked"
        );
        Ok(StatusCode::NO_CONTENT)
    } else {
        log_permission_denied(
            &user,
            "delete_list_permissions",
            "list:change_permission",
            Some(id),
        );
        Err(ErrorList::NoWritePermission.into())
    }
}

pub async fn add_global_permissions(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Json(payload): Json<Vec<UserPermission>>,
) -> Result<StatusCode, AppError> {
    if user_has_global_permission(&user, state.clone(), GlobalPermission::ChangePermission).await {
        let user_emails = payload
            .iter()
            .map(|p| p.user_email.clone())
            .collect::<Vec<_>>();
        let permissions = payload
            .iter()
            .map(|p| p.permission.clone())
            .collect::<Vec<_>>();

        let result = sqlx::query!(
            "INSERT INTO global_user_permissions (user_email, permission)
            SELECT user_email,permission FROM UNNEST($1::text[], $2::text[]) AS t(user_email, permission)",
            &user_emails,
            &permissions
        )
        .execute(&state.db_connection_pool)
        .await?;
        event!(
            Level::INFO,
            user_email = %user.email,
            changes = ?payload,
            inserted_count = result.rows_affected(),
            "Global permissions granted"
        );
        Ok(StatusCode::NO_CONTENT)
    } else {
        log_permission_denied(
            &user,
            "add_global_permissions",
            "global:change_permission",
            None,
        );
        Err(ErrorList::NoManageGlobalPermission.into())
    }
}

pub async fn delete_global_permissions(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Json(payload): Json<Vec<UserPermission>>,
) -> Result<StatusCode, AppError> {
    if user_has_global_permission(&user, state.clone(), GlobalPermission::ChangePermission).await {
        let user_emails = payload
            .iter()
            .map(|p| p.user_email.clone())
            .collect::<Vec<_>>();
        let permissions = payload
            .iter()
            .map(|p| p.permission.clone())
            .collect::<Vec<_>>();

        let result = sqlx::query!(
            "DELETE FROM global_user_permissions WHERE (user_email,permission) IN((
            SELECT user_email,permission FROM UNNEST($1::text[], $2::text[]) AS t(user_email, permission)))",
            &user_emails,
            &permissions
        )
        .execute(&state.db_connection_pool)
        .await?;
        event!(
            Level::INFO,
            user_email = %user.email,
            changes = ?payload,
            deleted_count = result.rows_affected(),
            "Global permissions revoked"
        );
        Ok(StatusCode::NO_CONTENT)
    } else {
        log_permission_denied(
            &user,
            "delete_global_permissions",
            "global:change_permission",
            None,
        );
        Err(ErrorList::NoManageGlobalPermission.into())
    }
}

fn verify_unsubscribe_signature(
    unsubscribe_text: &str,
    unsubscribe_signature: &str,
    hmac_secret: &str,
) -> Result<String, ErrorList> {
    type HmacSha256 = Hmac<Sha256>;

    let mut mac =
        HmacSha256::new_from_slice(hmac_secret.as_bytes()).expect("HMAC can take key of any size");
    mac.update(unsubscribe_text.as_bytes());

    let signature_bytes =
        hex::decode(unsubscribe_signature).map_err(|_| ErrorList::InvalidUnsubscribeSignature)?;

    if mac.verify_slice(&signature_bytes[..]).is_err() {
        return Err(ErrorList::InvalidUnsubscribeSignature);
    }

    let parts: Vec<&str> = unsubscribe_text.split('|').collect();
    if parts.len() != 2 {
        return Err(ErrorList::InvalidUnsubscribeSignature);
    }

    let expires: i64 = parts[0].parse().unwrap_or(0);
    if expires > 0 && expires < Timestamp::now().as_second() {
        return Err(ErrorList::UnsubscribeLinkExpired);
    }

    Ok(parts[1].to_string())
}

pub async fn unsubscribe(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<UnsubscribeRequest>,
) -> Result<StatusCode, AppError> {
    let hmac_secret = state.config.server.hmac_secret.clone().unwrap_or_default();
    let email = verify_unsubscribe_signature(
        &payload.unsubscribe_text,
        &payload.unsubscribe_signature,
        &hmac_secret,
    )
    .map_err(|error| {
        event!(
            Level::WARN,
            reason = %error,
            "Rejected unsubscribe request"
        );
        error
    })?;

    let result = sqlx::query!("DELETE FROM recipients WHERE email = $1", &email)
        .execute(&state.db_connection_pool)
        .await?;
    event!(
        Level::INFO,
        recipient_email = %email,
        deleted_count = result.rows_affected(),
        "Recipient unsubscribed"
    );

    Ok(StatusCode::NO_CONTENT)
}

pub async fn md_to_html(
    State(state): State<Arc<AppState>>,
    Json(body): Json<Markdown>,
) -> Result<(StatusCode, Json<EmailPreview>), AppError> {
    if body.markdown.len() > 100000 {
        return Err(ErrorList::MarkdownTooLong.into());
    }
    let body_html = markdown::to_html(&body.markdown);
    let template = load_template(&state.db_connection_pool, body.template_id).await;
    let html = match template.as_ref() {
        Some(template) => render_email_body(&body_html, Some(template), "Recipient", "#"),
        None => body_html,
    };

    Ok((StatusCode::OK, Json(EmailPreview { html })))
}

pub async fn get_email_tld(
    State(state): State<Arc<AppState>>,
) -> Result<(StatusCode, Json<EmailTld>), AppError> {
    Ok((
        StatusCode::OK,
        Json(EmailTld {
            tld: state.config.get_email_domain(),
        }),
    ))
}

pub async fn get_s3_upload_details(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
) -> Result<(StatusCode, Json<S3UploadDetails>), AppError> {
    if !user_has_global_permission(&user, state.clone(), GlobalPermission::ManageMedia).await {
        log_permission_denied(&user, "get_s3_upload_details", "global:manage_media", None);
        return Err(ErrorList::NoManageMediaPermission.into());
    }

    let credentials = state
        .aws_sdk_config
        .credentials_provider()
        .ok_or(ErrorList::InvalidCredentialsConfig)?
        .provide_credentials()
        .await?;

    let media_config = &state.config.media;
    let mut signing_context = SigningContext::new(
        Region::Custom(state.config.aws.region.clone()),
        Timestamp::now(),
        Service::S3,
        credentials.access_key_id(),
        credentials.secret_access_key(),
    );

    if let Some(session_token) = credentials.session_token() {
        signing_context = signing_context.with_session_token(session_token);
    }

    let policy = s3_signed_post::Policy::new_with_expiration_in_minutes(30, &signing_context)
        .bucket(&media_config.bucket)
        .content_length_range(1, media_config.max_upload_size_bytes)
        .starts_with_content_type("image/")
        .starts_with_key(&media_config.prefix)
        .success_action_redirect(&media_config.upload_success_redirect);

    let post_fields = policy.get_post_fields(&signing_context);
    let upload_url = policy.get_s3_upload_url(&signing_context);
    Ok((
        StatusCode::OK,
        Json(S3UploadDetails {
            post_fields,
            upload_url,
        }),
    ))
}

#[derive(Serialize)]
pub struct MediaObject {
    pub name: String,
    pub url: String,
    pub size: Option<i64>,
    pub last_modified: Option<String>,
}

fn encode_s3_key(key: &str) -> String {
    key.split('/')
        .map(|segment| {
            segment
                .bytes()
                .map(|byte| match byte {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                        (byte as char).to_string()
                    }
                    _ => format!("%{byte:02X}"),
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[derive(Deserialize)]
pub struct MediaUrlQuery {
    pub key: String,
}

#[derive(Serialize)]
pub struct MediaUrlResponse {
    pub url: String,
}

fn media_url_from_name(media_config: &MediaConfig, name: &str) -> String {
    let public_url = media_config.public_url.trim_end_matches('/');
    format!("{public_url}/{}", encode_s3_key(name))
}

fn media_url_from_key(media_config: &MediaConfig, key: &str) -> Option<String> {
    let name = key.strip_prefix(&media_config.prefix)?;
    if !is_valid_media_name(name) {
        return None;
    }
    Some(media_url_from_name(media_config, name))
}

pub async fn get_media_url(
    State(state): State<Arc<AppState>>,
    Query(query): Query<MediaUrlQuery>,
) -> Result<(StatusCode, Json<MediaUrlResponse>), AppError> {
    let url =
        media_url_from_key(&state.config.media, &query.key).ok_or(ErrorList::InvalidMediaName)?;
    Ok((StatusCode::OK, Json(MediaUrlResponse { url })))
}

pub async fn get_media(
    State(state): State<Arc<AppState>>,
) -> Result<(StatusCode, Json<Vec<MediaObject>>), AppError> {
    let client = aws_sdk_s3::Client::new(&state.aws_sdk_config);
    let media_config = &state.config.media;

    let pages: Vec<_> = client
        .list_objects_v2()
        .bucket(&media_config.bucket)
        .prefix(&media_config.prefix)
        .into_paginator()
        .send()
        .try_collect()
        .await?;

    let media = pages
        .into_iter()
        .flat_map(|page| page.contents.unwrap_or_default())
        .filter_map(|object| {
            let key = object.key?;
            let name = key.strip_prefix(&media_config.prefix)?;
            if name.is_empty() {
                return None;
            }
            Some(MediaObject {
                name: name.to_string(),
                url: media_url_from_name(media_config, name),
                size: object.size,
                last_modified: object.last_modified.map(|date| date.to_string()),
            })
        })
        .collect();

    Ok((StatusCode::OK, Json(media)))
}

fn is_valid_media_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

pub async fn delete_media(
    State(state): State<Arc<AppState>>,
    user: VerifiedEmailUser,
    Path(name): Path<String>,
) -> Result<StatusCode, AppError> {
    if !user_has_global_permission(&user, state.clone(), GlobalPermission::ManageMedia).await {
        log_permission_denied(&user, "delete_media", "global:manage_media", None);
        return Err(ErrorList::NoManageMediaPermission.into());
    }

    if !is_valid_media_name(&name) {
        return Err(ErrorList::InvalidMediaName.into());
    }

    let client = aws_sdk_s3::Client::new(&state.aws_sdk_config);
    client
        .delete_object()
        .bucket(&state.config.media.bucket)
        .key(state.config.media.key(&name))
        .send()
        .await?;

    event!(
        Level::INFO,
        user_email = %user.email,
        media_name = %name,
        "Media deleted"
    );
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests;
