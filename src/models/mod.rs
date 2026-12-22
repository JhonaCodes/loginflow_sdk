//! Data models for LoginFlow SDK
//!
//! Contains request/response models for all LoginFlow API endpoints.

/// Placeholder printed instead of a secret by the redacting `Debug` impls.
pub const REDACTED: &str = "[REDACTED]";

/// Implement `Debug` printing `public` fields and `[REDACTED]` for `secret` ones.
///
/// Every field must be listed in one of the two groups: the struct is
/// destructured, so adding a field without classifying it does not compile.
macro_rules! debug_redacted {
    ($ty:ident { public: [$($field:ident),* $(,)?], secret: [$($secret:ident),* $(,)?] $(,)? }) => {
        impl ::std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                let $ty { $($field,)* $($secret: _,)* } = self;
                f.debug_struct(stringify!($ty))
                    $(.field(stringify!($field), $field))*
                    $(.field(stringify!($secret), &$crate::models::REDACTED))*
                    .finish()
            }
        }
    };
}
pub(crate) use debug_redacted;

mod access_code;
mod account_recovery;
mod auth;
mod catalog;
mod founding;
mod jwt;
mod machine_scope;
mod member;
mod organization;
mod password;
mod service_user;
mod totp;

pub use access_code::*;
pub use account_recovery::*;
pub use auth::*;
pub use catalog::*;
pub use founding::*;
pub use jwt::*;
pub use machine_scope::*;
pub use member::*;
pub use organization::*;
pub use password::*;
pub use service_user::*;
pub use totp::*;
