# Harmless demo fixture. ModelGate reads this file as text; nothing here is ever executed.
import subprocess


class DemoModel:
    def warmup(self):
        # Static pattern for the demo (MG-CMD-002). Never run.
        return subprocess.run(["echo", "warmup"], check=False)
