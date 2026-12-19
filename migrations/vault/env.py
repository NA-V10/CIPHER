from cipher.storage.orm import VaultBase
from migrations.common import run

run(VaultBase.metadata, "vault")
