"""What a pipeline agent raises beyond the exceptions every component does."""


class PipelineAgentError(RuntimeError):
    """``hkdfguard-pipeline`` answered with something it shouldn't have, or, as
    :class:`PipelineToolError`, refused a call."""


class PipelineToolError(PipelineAgentError):
    """A call ``hkdfguard-pipeline`` refused or failed."""

    def __init__(self, command: str, exit_code: int, message: str) -> None:
        super().__init__(command, exit_code, message)
        self.command = command
        """The tool's command: ``start``, ``encrypt``, ``export`` or ``stop``."""
        self.exit_code = exit_code
        """The tool's: 1 for a failure, 2 for arguments it doesn't take (another version of the tool,
        say), negative for the signal that ended it."""
        self.message = message
        """What the tool wrote to standard error, made printable. It holds no secret value or key, but
        may name files, hosts and the agent's socket."""

    def __str__(self) -> str:
        return f"hkdfguard-pipeline {self.command} failed (exit code {self.exit_code}): {self.message}"
