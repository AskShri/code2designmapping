from sqlmodel import Session, create_engine

engine = create_engine("postgresql+psycopg://app:app@db:5432/app")


def get_session():
    with Session(engine) as session:
        yield session
