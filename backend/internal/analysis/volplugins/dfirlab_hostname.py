# DFIR Lab: machine name of a Linux memory image, read from the kernel's
# initial UTS namespace (what `hostname` prints on the machine).
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility


class Hostname(interfaces.plugins.PluginInterface):
    """Hostname and domain name of a Linux kernel (init_uts_ns)."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["Intel32", "Intel64", "AArch64"]),
        ]

    def _generator(self):
        vmlinux = self.context.modules[self.config["kernel"]]
        uts = vmlinux.object_from_symbol("init_uts_ns").name
        yield (0, (utility.array_to_string(uts.nodename), utility.array_to_string(uts.domainname), utility.array_to_string(uts.release)))

    def run(self):
        return renderers.TreeGrid([("Hostname", str), ("Domain", str), ("Release", str)], self._generator())
