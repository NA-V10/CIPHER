from cipher.storage.orm import MainBase
from migrations.common import run

run(MainBase.metadata, "main")
