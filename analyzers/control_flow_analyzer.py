"""Basic x86/x64 control-flow edges inferred from a bounded linear disassembly."""

from __future__ import annotations

import re

from analyzers.disasm_analyzer import disassemble_bytes
from core.exceptions import ValidationError
from core.models.advanced_models import ControlFlowEdge, ControlFlowResult

_MAX_CODE_BYTES = 1024 * 1024
_MAX_INSTRUCTIONS = 20_000
_DIRECT_TARGET = re.compile(r"^\s*(0x[0-9a-fA-F]+|[0-9]+)\b")


def _target(instruction) -> int | None:
    match = _DIRECT_TARGET.match(instruction.op_str)
    if not match:
        return None
    try:
        token = match.group(1)
        return int(token, 16 if token.lower().startswith("0x") else 10)
    except ValueError:
        return None


def build_control_flow(
    data: bytes,
    base_address: int = 0,
    mode: str = "64-bit",
) -> ControlFlowResult:
    """Infer basic-block starts and direct branch/call edges from raw x86/x64 bytes.

    This is a best-effort linear sweep, not emulation or a complete control-flow recovery.
    Direct targets must land on a decoded instruction inside the supplied byte range.
    """
    if len(data) > _MAX_CODE_BYTES:
        raise ValidationError(f"Control-flow input is limited to {_MAX_CODE_BYTES:,} bytes.")
    result = disassemble_bytes(
        data, base_address=base_address, mode=mode,
        section_name="control-flow input", max_instructions=_MAX_INSTRUCTIONS,
    )
    instructions = result.instructions
    if not instructions:
        return ControlFlowResult(mode=mode, instruction_count=0, block_starts=[], edges=[], warnings=result.warnings)

    by_address = {instruction.rva: index for index, instruction in enumerate(instructions)}
    leaders = {instructions[0].rva}
    targets: dict[int, str] = {}
    warnings = list(result.warnings)

    for index, instruction in enumerate(instructions):
        next_address = instructions[index + 1].rva if index + 1 < len(instructions) else None
        if instruction.is_jump or instruction.is_call or instruction.is_ret:
            target = _target(instruction)
            if target is not None and target in by_address:
                leaders.add(target)
                targets[instruction.rva] = target
            elif target is not None:
                warnings.append(f"Direct target 0x{target:x} is outside the decoded region.")
            if next_address is not None and (instruction.is_call or instruction.is_jump or instruction.is_ret):
                leaders.add(next_address)

    sorted_leaders = sorted(leaders)
    leader_for: dict[int, int] = {}
    current_leader = sorted_leaders[0]
    for instruction in instructions:
        if instruction.rva in leaders:
            current_leader = instruction.rva
        leader_for[instruction.rva] = current_leader

    edges: set[ControlFlowEdge] = set()
    for index, instruction in enumerate(instructions):
        next_address = instructions[index + 1].rva if index + 1 < len(instructions) else None
        source = leader_for[instruction.rva]
        if instruction.is_ret:
            continue
        if instruction.is_jump:
            target = targets.get(instruction.rva)
            if target is not None:
                edges.add(ControlFlowEdge(source, leader_for[target], "branch"))
            if instruction.mnemonic.lower() not in {"jmp", "ljmp"} and next_address is not None:
                edges.add(ControlFlowEdge(source, leader_for[next_address], "fallthrough"))
        elif instruction.is_call:
            target = targets.get(instruction.rva)
            if target is not None:
                edges.add(ControlFlowEdge(source, leader_for[target], "call"))
            if next_address is not None:
                edges.add(ControlFlowEdge(source, leader_for[next_address], "fallthrough"))
        elif next_address is not None and leader_for[next_address] != source:
            edges.add(ControlFlowEdge(source, leader_for[next_address], "fallthrough"))

    return ControlFlowResult(
        mode=mode,
        instruction_count=len(instructions),
        block_starts=sorted_leaders,
        edges=sorted(edges, key=lambda edge: (edge.source, edge.target, edge.kind)),
        warnings=warnings,
    )
