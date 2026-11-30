import pytest
from sqlalchemy.orm import sessionmaker

from permissionguard.database.connection import make_engine
from permissionguard.database.models import Base


@pytest.fixture
def session(tmp_path):
    engine = make_engine(tmp_path / "test.sqlite3")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as value:
        yield value
    engine.dispose()
