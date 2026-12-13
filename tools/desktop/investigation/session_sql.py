"""Bound SQL for engines with binary collation and ordered ASCII keys."""

from .session_query import FIELDS, Atom, Plan

SQL_OP = {"eq": "=", "ne": "<>", "gt": ">", "ge": ">=", "lt": "<", "le": "<="}


def compile_sql(plan: Plan):
    """Only validated identifiers enter the statement. Bind all literals."""
    params = []

    def render(node):
        if isinstance(node, Atom):
            if node.value is None:
                return node.field + (" IS NULL" if node.op == "eq" else " IS NOT NULL")
            params.append(node.value)
            return f"{node.field} {SQL_OP[node.op]} ?"
        if node.op == "not":
            return "NOT (" + render(node.terms[0]) + ")"
        if not node.terms:
            return "1=1"
        return "(" + f" {node.op.upper()} ".join(map(render, node.terms)) + ")"

    where = render(plan.expression)
    if plan.group:
        stmt = (
            f"SELECT {plan.group}, COUNT(*) FROM sessions WHERE {where} "
            f"GROUP BY {plan.group} ORDER BY {plan.group} ASC NULLS LAST"
        )
    else:
        order = ", ".join(
            f"{field} {'DESC' if desc else 'ASC'} NULLS LAST" for field, desc in plan.order
        )
        stmt = f"SELECT {', '.join(FIELDS)} FROM sessions WHERE {where} ORDER BY {order}"
    return f"{stmt} LIMIT {plan.limit + 1} OFFSET {plan.offset}", params
