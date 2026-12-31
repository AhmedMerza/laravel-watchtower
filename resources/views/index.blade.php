{{--
    Blocked addresses: list, block, unblock.

    Every action is a plain form POST. The unblock confirmation is a round
    trip rather than a confirm() dialog, so it works with JavaScript disabled
    and needs no inline script — see layout.blade.php.
--}}
@extends('watchtower::layout')

@section('title', 'Watchtower — Blocked Addresses')

@section('content')
    @php
        $durationLabels = [
            '1h'        => '1 hour',
            '24h'       => '24 hours',
            '7d'        => '7 days',
            'permanent' => 'Permanent',
        ];
        $filters = array_filter([
            'source' => $source,
            'state'  => $state === 'active' ? null : $state,
        ]);
    @endphp

    <header>
        <h1>Watchtower <span class="dot">·</span> Blocked Addresses</h1>
        {{-- Fully qualified: a package view can't assume the app kept Laravel's class aliases. --}}
        <span class="muted">{{ $blocks->total() }} {{ \Illuminate\Support\Str::plural('block', $blocks->total()) }} {{ $state === 'all' ? 'in total' : $state }} · <a href="#detectors">Detectors</a></span>
    </header>

    @if (session('watchtower_status'))
        <div class="notice">{{ session('watchtower_status') }}</div>
    @endif

    @if ($errors->any())
        <div class="notice error">
            <ul>
                @foreach ($errors->all() as $error)
                    <li>{{ $error }}</li>
                @endforeach
            </ul>
        </div>
    @endif

    <div class="panel">
        <h2>Block an address</h2>
        <form method="POST" action="{{ route('watchtower.ui.block') }}">
            @csrf
            {{-- Carried so a refused block returns to the list you were on. --}}
            <input type="hidden" name="source" value="{{ $source }}">
            <input type="hidden" name="state" value="{{ $state }}">
            <div class="row">
                <div>
                    <label for="ip">IP address or CIDR range</label>
                    <input type="text" id="ip" name="ip" class="mono" value="{{ old('ip') }}"
                           placeholder="203.0.113.4 or 203.0.113.0/24" required>
                </div>
                <div>
                    <label for="reason">Reason</label>
                    <input type="text" id="reason" name="reason" value="{{ old('reason') }}"
                           placeholder="Optional" maxlength="500">
                </div>
                <div class="narrow">
                    <label for="duration">Duration</label>
                    <select id="duration" name="duration">
                        @foreach ($durations as $duration)
                            <option value="{{ $duration }}" @selected(old('duration', '24h') === $duration)>
                                {{ $durationLabels[$duration] ?? $duration }}
                            </option>
                        @endforeach
                    </select>
                </div>
                @if ($scopes !== [])
                    <div class="narrow">
                        <label for="scope">Applies to</label>
                        <select id="scope" name="scope">
                            <option value="">The whole app</option>
                            @foreach ($scopes as $declared)
                                <option value="{{ $declared }}" @selected(old('scope') === $declared)>
                                    {{ $declared }} routes
                                </option>
                            @endforeach
                        </select>
                    </div>
                @endif
                <div class="narrow">
                    <button type="submit" class="primary">Block</button>
                </div>
            </div>
            <div style="margin-top: 0.625rem;">
                <label style="display: flex; align-items: center; gap: 0.4rem;">
                    <input type="checkbox" name="force" value="1" @checked(old('force'))>
                    <span>Allow a range wider than /16 (IPv4) or /32 (IPv6)</span>
                </label>
            </div>
        </form>
    </div>

    <div class="panel">
        <form method="GET" action="{{ route('watchtower.ui.index') }}">
            <div class="row">
                <div class="narrow">
                    <label for="filter-source">Source</label>
                    <select id="filter-source" name="source">
                        <option value="">Any source</option>
                        @foreach ($sources as $case)
                            <option value="{{ $case->value }}" @selected($source === $case->value)>{{ $case->value }}</option>
                        @endforeach
                    </select>
                </div>
                <div class="narrow">
                    <label for="filter-state">Showing</label>
                    <select id="filter-state" name="state">
                        @foreach ($states as $case)
                            <option value="{{ $case->value }}" @selected($state === $case->value)>{{ $case->label() }}</option>
                        @endforeach
                    </select>
                </div>
                <div class="narrow">
                    <button type="submit">Filter</button>
                </div>
            </div>
        </form>

        @if ($blocks->isEmpty())
            <div class="empty">
                @if ($filters === [])
                    Nothing is blocked.
                @else
                    No blocks match these filters.
                @endif
            </div>
        @else
            <table style="margin-top: 1rem;">
                <thead>
                    <tr>
                        <th>Address</th>
                        <th>Source</th>
                        <th>Reason</th>
                        <th>Blocked by</th>
                        <th>Blocked</th>
                        <th>Hits</th>
                        <th>Expires</th>
                        <th></th>
                    </tr>
                </thead>
                <tbody>
                    @php
                        // Built once: route() per row was a large part of the page's time.
                        $confirmUrl = route('watchtower.ui.index', $filters + ['page' => $blocks->currentPage(), 'confirm' => '__ID__']);
                    @endphp
                    @foreach ($blocks as $block)
                        @php
                            // Each read of a date attribute casts it again, so read it once.
                            [$createdAt, $expiresAt, $lastHitAt] = [$block->created_at, $block->expires_at, $block->last_hit_at];
                        @endphp
                        <tr>
                            <td class="mono nowrap">
                                {{ $block->ip }}
                                @if ($block->scope !== '')
                                    <br><span class="badge">{{ $block->scope }} routes</span>
                                @endif
                            </td>
                            <td class="nowrap">
                                <span class="badge">{{ $block->source->value }}</span>
                                @if ($block->source_env)
                                    <br><span class="muted">{{ $block->source_env }}</span>
                                @endif
                            </td>
                            <td class="secondary">
                                {{ $block->reason ?: '—' }}
                                @if ($block->log_entry_id && $logScopeUrl)
                                    <br><a href="{{ $logScopeUrl }}?log={{ $block->log_entry_id }}">View log entry</a>
                                @endif
                            </td>
                            <td class="secondary">{{ $block->blocked_by ?: '—' }}</td>
                            <td class="muted nowrap" title="{{ $createdAt }}">
                                {{ $createdAt?->diffForHumans() ?? '—' }}
                            </td>
                            <td class="secondary nowrap" @if ($lastHitAt) title="last hit {{ $lastHitAt }}" @endif>
                                {{ $block->hits }}
                                @if ($lastHitAt)
                                    <br><span class="muted">{{ $lastHitAt->diffForHumans() }}</span>
                                @endif
                            </td>
                            <td class="nowrap" @if ($expiresAt) title="{{ $expiresAt }}" @endif>
                                @if ($expiresAt === null)
                                    Never
                                @elseif ($expiresAt->isPast())
                                    <span class="badge expired">expired {{ $expiresAt->diffForHumans() }}</span>
                                @else
                                    {{ $expiresAt->diffForHumans() }}
                                @endif
                            </td>
                            <td class="nowrap" style="text-align: right;">
                                @if ($confirm === $block->id)
                                    <form method="POST" action="{{ route('watchtower.ui.unblock') }}" class="inline-form">
                                        @csrf
                                        <input type="hidden" name="id" value="{{ $block->id }}">
                                        {{-- So the redirect comes back to this filter and page. --}}
                                        <input type="hidden" name="source" value="{{ $source }}">
                                        <input type="hidden" name="state" value="{{ $state }}">
                                        <input type="hidden" name="page" value="{{ $blocks->currentPage() }}">
                                        <button type="submit" class="primary">Unblock</button>
                                    </form>
                                    <a href="{{ route('watchtower.ui.index', $filters + ['page' => $blocks->currentPage()]) }}">Cancel</a>
                                @else
                                    <a href="{{ str_replace('__ID__', $block->id, $confirmUrl) }}">Unblock</a>
                                @endif
                            </td>
                        </tr>
                    @endforeach
                </tbody>
            </table>

            @if ($blocks->lastPage() > 1)
                <div class="pager">
                    @if ($blocks->previousPageUrl())
                        <a href="{{ $blocks->previousPageUrl() }}" rel="prev">Previous</a>
                    @else
                        <span class="disabled">Previous</span>
                    @endif

                    <span class="muted">Page {{ $blocks->currentPage() }} of {{ $blocks->lastPage() }}</span>

                    @if ($blocks->nextPageUrl())
                        <a href="{{ $blocks->nextPageUrl() }}" rel="next">Next</a>
                    @else
                        <span class="disabled">Next</span>
                    @endif
                </div>
            @endif
        @endif
    </div>

    {{--
        Detectors (#142): read-only, plus one way out. Arming, thresholds and
        re-arming stay in config; the only action here makes a blocking
        detector warn, and it confirms by round trip like Unblock does.
    --}}
    <div class="panel" id="detectors">
        <h2>Detectors</h2>
        @if ($detectors === null)
            <div class="empty">Couldn't read the detectors' state: the cache store didn't answer.</div>
        @else
            @unless ($autoBlockEnabled)
                <p class="muted">Auto-blocking is off (<span class="mono">auto_block.enabled</span>), so no detector is counting.</p>
            @endunless
            <table>
                <thead>
                    <tr>
                        <th>Detector</th>
                        <th>Mode</th>
                        <th>Threshold</th>
                        <th>Scope</th>
                        <th></th>
                    </tr>
                </thead>
                <tbody>
                    @foreach ($detectors as $detector)
                        <tr>
                            <td class="mono nowrap">{{ $detector['name'] }}</td>
                            <td class="nowrap">
                                @if (! $detector['enabled'])
                                    <span class="muted">off</span>
                                @else
                                    <span class="badge">{{ $detector['mode'] }}</span>
                                    @if ($detector['override'])
                                        <br><span class="muted">switched from block{{ $detector['override']['by'] ? ' by '.$detector['override']['by'] : '' }}{{ $detector['override']['at'] ? ', '.\Illuminate\Support\Carbon::createFromTimestamp($detector['override']['at'])->diffForHumans() : '' }}</span>
                                    @endif
                                @endif
                            </td>
                            <td class="secondary nowrap">{{ $detector['count'] }} in {{ $detector['window'] }} min</td>
                            <td class="secondary">{{ $detector['scope'] ? $detector['scope'].' routes' : 'The whole app' }}</td>
                            <td class="nowrap" style="text-align: right;">
                                @if ($detector['enabled'] && $detector['mode'] === 'block')
                                    @if ($confirmWarn === $detector['name'])
                                        <form method="POST" action="{{ route('watchtower.ui.detectors.warn') }}" class="inline-form">
                                            @csrf
                                            <input type="hidden" name="detector" value="{{ $detector['name'] }}">
                                            <input type="hidden" name="source" value="{{ $source }}">
                                            <input type="hidden" name="state" value="{{ $state }}">
                                            <button type="submit" class="primary">Switch to warn</button>
                                        </form>
                                        <a href="{{ route('watchtower.ui.index', $filters) }}#detectors">Cancel</a>
                                    @else
                                        <a href="{{ route('watchtower.ui.index', $filters + ['warn' => $detector['name']]) }}#detectors">Switch to warn</a>
                                    @endif
                                @endif
                            </td>
                        </tr>
                    @endforeach
                </tbody>
            </table>
            <p class="muted" style="margin-top: 0.75rem;">
                Switch to warn keeps a detector in warn mode until that detector's config changes; it can't be undone here.
                To see what each detector would have blocked, run <span class="mono">php artisan watchtower:simulate</span>.
            </p>
        @endif
    </div>
@endsection
