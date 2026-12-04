//! The package's service provider: `PasskeysServiceProvider`.

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use laravel::auth::{Authenticate, RedirectIfAuthenticated};
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::Throttle;
use laravel::http::{MiddlewareGroup, Request};
use laravel::routing::Router;
use laravel::time::ToSpan;

use crate::config::PasskeysConfig;
use crate::errors::fail;
use crate::http;
use crate::middleware::RequirePassword;
use crate::passkey::Passkey;
use crate::passkeys::Passkeys;
use crate::user::PasskeyAuthenticatable;

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers the package's configuration, the `passkeys` migration, and the passkey routes for
/// the user model `U`.
///
/// Register it in `src/app.rs`:
///
/// ```ignore
/// use laravel_passkey::PasskeysServiceProvider;
///
/// Application::configure()
///     .with_providers(|providers| {
///         providers.add(PasskeysServiceProvider::<User>::new());
///     })
/// ```
pub struct PasskeysServiceProvider<U> {
    passkeys: Passkeys<U>,
    management_middleware: MiddlewareGroup,
    registers_routes: bool,
    registers_migrations: bool,
    marker: PhantomData<fn() -> U>,
}

impl<U> fmt::Debug for PasskeysServiceProvider<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeysServiceProvider")
            .field("passkeys", &self.passkeys)
            .field("registers_routes", &self.registers_routes)
            .field("registers_migrations", &self.registers_migrations)
            .finish_non_exhaustive()
    }
}

impl<U: PasskeyAuthenticatable> Default for PasskeysServiceProvider<U> {
    fn default() -> Self {
        Self {
            passkeys: Passkeys::default(),
            management_middleware: MiddlewareGroup::new().with(RequirePassword),
            registers_routes: true,
            registers_migrations: true,
            marker: PhantomData,
        }
    }
}

impl<U: PasskeyAuthenticatable> PasskeysServiceProvider<U> {
    /// Creates the provider.
    pub fn new() -> Self {
        Self::default()
    }

    /// Doesn't register the passkey routes, for an application that routes the
    /// [`http`](crate::http) handlers itself: `Passkeys::ignoreRoutes()`.
    pub fn ignore_routes(mut self) -> Self {
        self.registers_routes = false;
        self
    }

    /// Doesn't register the `passkeys` migration, for an application that creates the table in a
    /// migration of its own (PHP publishes the migration into the application).
    pub fn ignore_migrations(mut self) -> Self {
        self.registers_migrations = false;
        self
    }

    /// The middleware of the passkey management routes, which create and delete passkeys:
    /// `passkeys.management_middleware`. It is [`RequirePassword`] by default, Laravel's
    /// `password.confirm`; pass an empty group to turn it off.
    pub fn management_middleware(mut self, middleware: MiddlewareGroup) -> Self {
        self.management_middleware = middleware;
        self
    }

    /// Decides whether a passkey-verified user may log in, for example to block suspended
    /// accounts: `Passkeys::authorizeLoginUsing`. Return `Ok(false)` to refuse the login with
    /// "Unable to sign in with this account.", or an error of your own, such as an `invalid!`
    /// validation error with a custom message.
    ///
    /// ```ignore
    /// PasskeysServiceProvider::<User>::new().authorize_login_using(|_request, user, _passkey| {
    ///     if user.banned_at.is_some() {
    ///         laravel::validation::invalid!(credential => "This account has been banned.");
    ///     }
    ///
    ///     Ok(true)
    /// })
    /// ```
    pub fn authorize_login_using<F>(mut self, authorize: F) -> Self
    where
        F: Fn(&Request, &U, &Passkey) -> laravel::Result<bool> + Send + Sync + 'static,
    {
        self.passkeys.authorize_login = Some(Arc::new(authorize));
        self
    }
}

impl<U: PasskeyAuthenticatable> ServiceProvider for PasskeysServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(self.passkeys.clone());

        if self.registers_migrations {
            app.migrations().add(migrations());
        }

        if self.registers_routes {
            let config = app.config().section::<PasskeysConfig>().clone();
            let management = self.management_middleware.clone();

            app.routing().web(move |route| {
                routes::<U>(route, &config, &management);
            });
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<PasskeysConfig>();
        let guard = &config.guard;

        // An unreadable throttle would leave the passkey routes unthrottled...
        config.throttle_limit()?;

        if guard != "web" {
            return Err(fail(format!(
                "Passkeys guard [{guard}] is not defined: Laravel Rust applications have a single session guard, `web`"
            )));
        }

        Ok(())
    }
}

/// Registers the passkey routes, as PHP's `routes/routes.php` does.
fn routes<U: PasskeyAuthenticatable>(route: &mut Router, config: &PasskeysConfig, management: &MiddlewareGroup) {
    let throttle = config
        .throttle_limit()
        .ok()
        .flatten()
        .map(|(max, minutes)| MiddlewareGroup::new().with(Throttle::per(max, minutes.minutes())))
        .unwrap_or_default();

    route
        .get("/passkeys/login/options", http::login_options::<U>)
        .middleware(RedirectIfAuthenticated)
        .middleware(throttle.clone());

    route
        .post("/passkeys/login", http::login::<U>)
        .middleware(RedirectIfAuthenticated)
        .middleware(throttle.clone());

    let management = management.clone();
    route.middleware(Authenticate).group(move |route| {
        route
            .get("/passkeys/confirm/options", http::confirm_options::<U>)
            .middleware(throttle.clone());

        route
            .post("/passkeys/confirm", http::confirm::<U>)
            .middleware(throttle.clone());

        route
            .get("/user/passkeys/options", http::registration_options::<U>)
            .middleware(management.clone())
            .middleware(throttle.clone());

        route
            .post("/user/passkeys", http::store::<U>)
            .middleware(management.clone())
            .middleware(throttle.clone());

        route
            .delete("/user/passkeys/{passkey}", http::destroy::<U>)
            .middleware(management.clone());
    });
}
