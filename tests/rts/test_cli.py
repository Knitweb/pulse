from knitweb.rts.cli import _chase_order, _initial_state, _pouw_verified_advance_order, build_parser


def test_parser_requires_peer_only_for_join_role():
    parser = build_parser()
    host_args = parser.parse_args(["--role", "host", "--port", "9999"])
    assert host_args.role == "host"
    assert host_args.port == 9999

    join_args = parser.parse_args(["--role", "join", "--peer", "127.0.0.1:9999"])
    assert join_args.peer == "127.0.0.1:9999"


def test_initial_state_is_identical_across_calls():
    """Both processes call this independently -- it must be perfectly
    deterministic, or lockstep has no agreed starting point."""
    a, b = _initial_state(), _initial_state()
    assert a.content_hash() == b.content_hash()
    assert set(a.units) == {"red-1", "blue-1"}


def test_pouw_verified_advance_order_returns_a_confirmed_walkable_path():
    order = _pouw_verified_advance_order("red-1", (0, 2), (11, 3), tick=0)
    assert order.kind == "move"
    assert order.unit_id == "red-1"
    assert order.tick == 0
    assert len(order.path) > 0
    # Every waypoint must be one orthogonal step from the previous one.
    cells = [(0, 2), *order.path]
    for a, b in zip(cells, cells[1:]):
        assert abs(a[0] - b[0]) + abs(a[1] - b[1]) == 1


def test_chase_order_attacks_when_already_adjacent():
    order = _chase_order("red-1", (5, 2), "blue-1", (5, 3), tick=7)
    assert order.kind == "attack"
    assert order.target_unit == "blue-1"
    assert order.tick == 7


def test_chase_order_steps_one_cell_closer_when_not_adjacent():
    order = _chase_order("red-1", (0, 2), "blue-1", (5, 2), tick=3)
    assert order.kind == "move"
    assert len(order.path) == 1
    assert abs(order.path[0][0] - 0) + abs(order.path[0][1] - 2) == 1  # one orthogonal step
