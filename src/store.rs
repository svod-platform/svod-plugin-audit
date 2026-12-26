use std::{
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use diesel::{
    QueryableByName, sql_query,
    sql_types::{Array, BigInt, Jsonb, Nullable, SmallInt, Text, Uuid as SqlUuid},
};
use diesel_async::RunQueryDsl;
use serde::Serialize;
use serde_json::Value;
use svod_kernel::{domain::access::AuthUser, storage::PgPool, telemetry};
use tokio::{
    sync::{mpsc, oneshot},
    time,
};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    api::{Config, Filters},
    graphql::{GraphqlAudit, GraphqlMode},
    scope::Category,
};

const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const READ_CONFIG: &str =
    "SELECT revision, categories, graphql_mode FROM svod_audit_config WHERE singleton";

pub(crate) struct Event {
    pub(crate) category: Category,
    pub(crate) method: &'static str,
    pub(crate) scope: String,
    pub(crate) action: &'static str,
    pub(crate) actor: Option<String>,
    pub(crate) status: i16,
    pub(crate) trace_id: Uuid,
    pub(crate) graphql: Option<Value>,
    pub(crate) revision: i64,
    pub(crate) occurred_ms: i64,
}

#[derive(QueryableByName, Serialize, ToSchema)]
#[schema(as = AuditEvent)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Entry {
    #[diesel(sql_type = BigInt)]
    pub(crate) id: i64,
    #[diesel(sql_type = Text)]
    occurred_at: String,
    #[diesel(sql_type = Text)]
    #[schema(value_type = Category)]
    category: String,
    #[diesel(sql_type = Text)]
    method: String,
    #[diesel(sql_type = Text)]
    scope: String,
    #[diesel(sql_type = Text)]
    action: String,
    #[diesel(sql_type = Nullable<Text>)]
    actor_id: Option<String>,
    #[diesel(sql_type = SmallInt)]
    status: i16,
    #[diesel(sql_type = SqlUuid)]
    trace_id: Uuid,
    #[diesel(sql_type = Nullable<Jsonb>)]
    #[schema(value_type = Option<GraphqlAudit>)]
    graphql: Option<Value>,
}

#[derive(QueryableByName)]
struct ConfigRow {
    #[diesel(sql_type = BigInt)]
    revision: i64,
    #[diesel(sql_type = Array<Text>)]
    categories: Vec<String>,
    #[diesel(sql_type = Text)]
    graphql_mode: String,
}

struct VersionedConfig {
    revision: i64,
    config: Config,
}

impl TryFrom<ConfigRow> for VersionedConfig {
    type Error = anyhow::Error;

    fn try_from(row: ConfigRow) -> Result<Self, Self::Error> {
        let graphql_mode = GraphqlMode::parse(&row.graphql_mode)
            .ok_or_else(|| anyhow::anyhow!("Unknown audit mode"))?;
        let categories = row
            .categories
            .iter()
            .map(|value| {
                Category::parse(value).ok_or_else(|| anyhow::anyhow!("Unknown audit category"))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            revision: row.revision,
            config: Config {
                categories,
                graphql_mode,
            },
        })
    }
}

pub(crate) struct Policy {
    pub(crate) revision: i64,
    pub(crate) mode: GraphqlMode,
}

enum Pending {
    Event(Event),
    Flush(oneshot::Sender<()>),
}

pub(crate) struct Audit {
    pool: Option<PgPool>,
    queue: Option<mpsc::Sender<Pending>>,
    config: Arc<RwLock<Option<VersionedConfig>>>,
}

svod_kernel::port!(Audit, "AuditLog");

impl Audit {
    pub(crate) async fn new(pool: Option<PgPool>) -> Self {
        let config = Arc::new(RwLock::new(None));
        let queue = if let Some(pool) = pool.as_ref() {
            if let Ok(Ok(row)) = time::timeout(WRITE_TIMEOUT, read_config(pool)).await {
                cache_config(&config, row);
            }
            let (send, mut recv) = mpsc::channel(256);
            let config = config.clone();
            let pool = pool.clone();
            tokio::spawn(async move {
                let mut refresh = time::interval(Duration::from_secs(2));
                refresh.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        pending = recv.recv() => match pending {
                            Some(Pending::Event(event)) => {
                                if !matches!(time::timeout(WRITE_TIMEOUT, insert(&pool, event)).await, Ok(Ok(()))) {
                                    telemetry::count("audit", "write_failed", 1);
                                }
                            }
                            Some(Pending::Flush(done)) => {
                                let _ = done.send(());
                            }
                            None => break,
                        },
                        _ = refresh.tick() => {
                            if let Ok(Ok(row)) = time::timeout(WRITE_TIMEOUT, read_config(&pool)).await {
                                cache_config(&config, row);
                            } else {
                                telemetry::count("audit", "config_read_failed", 1);
                            }
                        }
                    }
                }
            });
            Some(send)
        } else {
            None
        };
        Self {
            pool,
            queue,
            config,
        }
    }

    pub(crate) fn is_available(&self) -> bool {
        self.queue.is_some()
    }

    pub(crate) fn policy(&self, category: Category) -> Option<Policy> {
        let guard = self.config.read().ok()?;
        let cfg = guard.as_ref()?;
        cfg.config.categories.contains(&category).then_some(Policy {
            revision: cfg.revision,
            mode: cfg.config.graphql_mode,
        })
    }

    pub(crate) fn enqueue(&self, event: Event) {
        if let Some(sender) = self.queue.as_ref()
            && sender.try_send(Pending::Event(event)).is_err()
        {
            telemetry::count("audit", "queue_dropped", 1);
        }
    }

    pub(crate) async fn flush(&self) -> anyhow::Result<()> {
        let Some(queue) = self.queue.as_ref() else {
            return Ok(());
        };
        time::timeout(Duration::from_secs(10), async {
            let (done, flushed) = oneshot::channel();
            queue
                .send(Pending::Flush(done))
                .await
                .map_err(|_| anyhow::anyhow!("Audit writer stopped"))?;
            flushed.await?;
            Ok(())
        })
        .await?
    }

    pub(crate) async fn config(&self) -> anyhow::Result<Config> {
        let row = time::timeout(WRITE_TIMEOUT, read_config(self.pool()?)).await??;
        let result = row.config.clone();
        cache_config(&self.config, row);
        Ok(result)
    }

    pub(crate) async fn update(
        &self,
        config: Config,
        actor: &str,
        trace_id: Uuid,
    ) -> anyhow::Result<Config> {
        let result: anyhow::Result<ConfigRow> = time::timeout(WRITE_TIMEOUT, async {
            let mut db = self.pool()?.get().await?;
            let categories: Vec<_> = config
                .categories
                .iter()
                .map(|category| category.as_str())
                .collect();
            Ok(sql_query(include_str!("../sql/update_config.sql"))
                .bind::<Array<Text>, _>(categories)
                .bind::<Text, _>(config.graphql_mode.as_str())
                .bind::<Text, _>(actor)
                .bind::<SqlUuid, _>(trace_id)
                .get_result(&mut *db)
                .await?)
        })
        .await?;
        let row = VersionedConfig::try_from(result?)?;
        let result = row.config.clone();
        cache_config(&self.config, row);
        Ok(result)
    }

    pub(crate) async fn list(&self, filters: Filters, limit: i64) -> anyhow::Result<Vec<Entry>> {
        time::timeout(WRITE_TIMEOUT, async {
            let mut db = self.pool()?.get().await?;
            Ok(sql_query(include_str!("../sql/list.sql"))
                .bind::<Nullable<BigInt>, _>(filters.before)
                .bind::<Nullable<Text>, _>(filters.category.map(Category::as_str))
                .bind::<Nullable<Text>, _>(filters.actor_id)
                .bind::<Nullable<SmallInt>, _>(filters.status)
                .bind::<Nullable<SqlUuid>, _>(filters.trace_id)
                .bind::<Nullable<BigInt>, _>(filters.from_ms)
                .bind::<Nullable<BigInt>, _>(filters.until_ms)
                .bind::<BigInt, _>(limit + 1)
                .load(&mut *db)
                .await?)
        })
        .await?
    }

    fn pool(&self) -> anyhow::Result<&PgPool> {
        self.pool
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Audit requires PostgreSQL"))
    }
}

fn cache_config(cache: &RwLock<Option<VersionedConfig>>, config: VersionedConfig) {
    if let Ok(mut current) = cache.write()
        && current
            .as_ref()
            .is_none_or(|current| current.revision < config.revision)
    {
        *current = Some(config);
    }
}

async fn read_config(pool: &PgPool) -> anyhow::Result<VersionedConfig> {
    let mut db = pool.get().await?;
    sql_query(READ_CONFIG)
        .get_result::<ConfigRow>(&mut *db)
        .await?
        .try_into()
}

async fn insert(pool: &PgPool, event: Event) -> anyhow::Result<()> {
    let mut db = pool.get().await?;
    sql_query(include_str!("../sql/insert.sql"))
        .bind::<Text, _>(event.category.as_str())
        .bind::<Text, _>(event.method)
        .bind::<Text, _>(event.scope)
        .bind::<Text, _>(event.action)
        .bind::<Nullable<Text>, _>(event.actor)
        .bind::<SmallInt, _>(event.status)
        .bind::<BigInt, _>(event.occurred_ms)
        .bind::<SqlUuid, _>(event.trace_id)
        .bind::<BigInt, _>(event.revision)
        .bind::<Nullable<Jsonb>, _>(event.graphql)
        .execute(&mut *db)
        .await?;
    Ok(())
}

pub(crate) fn actor_id(user: &AuthUser) -> Option<&str> {
    (!user.is_guest() && valid_actor_id(user.uid())).then(|| user.uid())
}

pub(crate) fn valid_actor_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 512 && !id.chars().any(char::is_control)
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}
