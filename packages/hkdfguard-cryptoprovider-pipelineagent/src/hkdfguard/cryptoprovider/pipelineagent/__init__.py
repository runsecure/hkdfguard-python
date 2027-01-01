"""Encrypts a pipeline's secrets under a data encryption key (DEK) that never enters this process.

:class:`PipelineAgent` drives ``hkdfguard-pipeline``, the native library's pipeline tool: the tool
generates the DEK in an agent process of its own, in locked memory, encrypts one value at a time, and
seals the DEK, signed, to each host pinned when the agent started. It is a
:class:`~hkdfguard.abstractions.PipelineValueEncryptor`, so every pipeline secret writer takes one in
the place of ``hkdfguard.cryptoprovider.managed``'s ``PipelineDataProtector``. Linux only."""

from hkdfguard.cryptoprovider.pipelineagent._agent import PipelineAgent
from hkdfguard.cryptoprovider.pipelineagent._errors import PipelineAgentError, PipelineToolError
from hkdfguard.cryptoprovider.pipelineagent._release import Release, SealedHost

__all__ = ["PipelineAgent", "PipelineAgentError", "PipelineToolError", "Release", "SealedHost"]
