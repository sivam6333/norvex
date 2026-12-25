import secrets
from pathlib import Path

db = secrets.token_hex(18)
values = {
    'POSTGRES_PASSWORD': db,
    'DATABASE_URL': f'postgresql+psycopg://norvex:{db}@127.0.0.1:5432/norvex',
    'NEO4J_PASSWORD': secrets.token_hex(18),
    'JWT_SECRET': secrets.token_hex(40),
    'ADMIN_USERNAME': 'analyst',
    'ADMIN_PASSWORD': secrets.token_hex(16),
}
with Path(__file__).with_name('.env').open('x') as env:
    for name, value in values.items():
        print(f'{name}={value}', file=env)
print('Local credentials saved in .env. Keep this file private.')
