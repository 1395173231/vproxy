use std::sync::Arc;

use base64::Engine;
use http::{HeaderMap, header};

use super::{Error, Extension};
use crate::sticky::{StickyAuth, ct_eq};

/// Enum representing different types of authenticators.
#[derive(Clone)]
pub enum Authenticator {
    /// No authentication with an IP whitelist.
    None,
    /// Password authentication with a username, password, and IP whitelist.
    Password { username: String, password: String },
    /// Shared-secret authentication that leases a sticky source address.
    Sticky(Arc<StickyAuth>),
}

impl Authenticator {
    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<Extension, Error> {
        match self {
            Authenticator::None => Ok(Extension::default()),
            Authenticator::Password { username, password } => {
                let (auth_username, auth_password) = credentials(headers)?;

                // Check if the username and password are correct
                if !auth_username.starts_with(username) || !ct_eq(&auth_password, password) {
                    return Err(Error::Forbidden);
                }

                Extension::try_from(username, auth_username)
                    .await
                    .map_err(|_| Error::Forbidden)
            }
            Authenticator::Sticky(sticky) => {
                let (auth_username, auth_password) = credentials(headers)?;

                sticky
                    .authenticate(&auth_username, &auth_password)
                    .map_err(|error| {
                        tracing::debug!("[HTTP] sticky authentication failed: {error}");
                        Error::Forbidden
                    })
            }
        }
    }
}

/// Extracts the username and password from a `Proxy-Authorization: Basic` header.
fn credentials(headers: &HeaderMap) -> Result<(String, String), Error> {
    let encoded = headers
        .get(header::PROXY_AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Basic "))
        .ok_or(Error::ProxyAuthenticationRequired)?;

    let mut decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or(Error::ProxyAuthenticationRequired)?;

    // Split on the *last* ':', which is the long-standing behaviour here. Note
    // that this assigns any extra colons to the username, not the password, so a
    // secret containing ':' cannot round-trip; `sticky_runtime` rejects one.
    let separator = decoded
        .rfind(':')
        .ok_or(Error::ProxyAuthenticationRequired)?;
    let password = decoded[separator + 1..].to_owned();
    decoded.truncate(separator);

    Ok((decoded, password))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_map(credentials: &str) -> HeaderMap {
        let encoded = base64::engine::general_purpose::STANDARD.encode(credentials);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::PROXY_AUTHORIZATION,
            format!("Basic {encoded}").parse().expect("valid header"),
        );
        headers
    }

    #[test]
    fn splits_on_the_last_colon() {
        let (username, password) = credentials(&header_map("user:pass")).expect("credentials");
        assert_eq!(username, "user");
        assert_eq!(password, "pass");
    }

    #[test]
    fn extra_colons_land_in_the_username() {
        // Documents the split direction: the password is only ever the final
        // segment, which is why a sticky secret may not contain ':'.
        let (username, password) = credentials(&header_map("user:pa:ss")).expect("credentials");
        assert_eq!(username, "user:pa");
        assert_eq!(password, "ss");
    }

    #[test]
    fn accepts_an_empty_password() {
        let (username, password) = credentials(&header_map("user:")).expect("credentials");
        assert_eq!(username, "user");
        assert_eq!(password, "");
    }

    #[test]
    fn requires_authentication_when_the_header_is_absent_or_unusable() {
        for headers in [HeaderMap::new(), header_map("no-colon-here")] {
            assert!(matches!(
                credentials(&headers),
                Err(Error::ProxyAuthenticationRequired)
            ));
        }
    }
}
