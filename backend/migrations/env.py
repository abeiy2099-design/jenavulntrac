from alembic import context
from sqlalchemy import engine_from_config, pool

from jenavulntrac import models  # noqa: F401  (registers tables)
from jenavulntrac.config import settings
from jenavulntrac.db import Base

config = context.config
config.set_main_option("sqlalchemy.url", settings.database_url)


def run() -> None:
    engine = engine_from_config(config.get_section(config.config_ini_section, {}), prefix="sqlalchemy.",
                                poolclass=pool.NullPool)
    with engine.connect() as conn:
        context.configure(connection=conn, target_metadata=Base.metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()


run()
