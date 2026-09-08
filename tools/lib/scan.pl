#!/usr/bin/env perl
#
# scan.pl — the matching engine behind tools/no-card-constants.sh.
#
# Reads "<origin>\t<path>\t<line>\t<text>" records on stdin and reports any
# that carry a forbidden constant.
#
# This is a port of the engine in the iOS twin, eidkit-ios, and the ported
# parts are deliberately unchanged: the same three byte-run passes, the same
# rolling window, the same exact-path/named-value allowlist, the same
# `spec-cite` escape. Their history is worth carrying: an earlier iOS version
# claimed to catch "ANY spelling" and in fact matched only 0x-prefixed bytes
# and same-line bracketed decimal lists. A certificate path written as
# UInt8(171), UInt8(1), ... walked straight through it, as did every octal,
# binary, escaped and split-across-lines form, and it reported "clean" for
# months. The engine normalises FIRST and then matches, so a new wrapper syntax
# is one line in normalise() rather than a new regex per rule.
#
# NO WORKED EXAMPLE IN THIS FILE QUOTES A VALUE, AND THE OMISSION IS NOT
# COSMETIC. It used to quote invented ones, which was already the second
# position: an earlier revision inherited a REAL certificate path from the iOS
# twin, in a COMMENT, and shipped it for eleven commits. That is the subtler
# form of the trap this gate exists to close — the worked example that makes a
# guard's documentation clear is itself the forbidden value, and no scan could
# see it, because this file excluded itself.
#
# THIS FILE IS NOW SCANNED, by the `guardByteRun` rule in
# tools/card-constants.rules, in the tree and in every commit. So the examples
# describe the SHAPE and NAME THE FIXTURE that holds it, exactly as the iOS
# twin's engine does. tools/scanner-tests/ is where the digits live; it is the
# one place they can, because its fixtures exist in order to BE constants the
# engine must find. Do not "improve" a fixture's value into this file.
#
# TWO RULE KINDS ARE NEW HERE, AND THEY ARE THE REASON THIS REPOSITORY CAN
# CARRY A GUARD WITHOUT CARRYING THE THING IT GUARDS AGAINST:
#
#   run      any byte run of N or more bytes, in a scoped set of paths, is a
#            finding unless it is cited or allowlisted. A DENYLIST NAMES THE
#            CONSTANTS IT FORBIDS; this does not, so it needs no card knowledge
#            and it also catches the constants of a card nobody wrote a rule
#            for.
#   context  a line that is demonstrably BINDING a key reference, and carries
#            any byte literal at all. The iOS twin spells the same rule as
#            `byte <rule> <hex> <context>`, naming the two real key-reference
#            values; this form names none and fires on all of them.
#
# The `sequence` / `citable` / `wording` / `byte` kinds are kept, byte for byte
# compatible with the iOS rule files, so a private denylist written for that
# repository can be pointed at this one unchanged (see EIDKIT_EXTRA_RULES in
# tools/no-card-constants.sh).
#
# SPDX-License-Identifier: MIT

use strict;
use warnings;

my ($rules_path, $allowlist_path) = @ARGV;
die "usage: scan.pl <rules> <allowlist>\n" unless defined $rules_path;

# ── Rules ──────────────────────────────────────────────────────────────────
my (@sequences, @wordings, @bytes, @runs, @contexts);
open(my $rf, "<", $rules_path) or die "cannot read rules $rules_path: $!\n";
while (my $l = <$rf>) {
    chomp $l;
    next if $l =~ /^\s*(#|$)/;
    my ($kind, $rule, $rest) = $l =~ /^\s*(\S+)\s+(\S+)\s+(.*?)\s*$/;
    next unless defined $rest;
    if ($kind eq "sequence" || $kind eq "citable") {
        push @sequences, { rule => $rule, hex => uc($rest), citable => ($kind eq "citable") };
    } elsif ($kind eq "wording") {
        push @wordings, { rule => $rule, re => $rest };
    } elsif ($kind eq "byte") {
        my ($value, $context) = $rest =~ /^(\S+)\s+(.*)$/;
        next unless defined $context;
        push @bytes, { rule => $rule, hex => uc($value), value => hex($value), context => $context };
    } elsif ($kind eq "context") {
        push @contexts, { rule => $rule, re => $rest };
    } elsif ($kind eq "run") {
        my ($min, $passes, $scope) = $rest =~ /^(\d+)\s+(\S+)\s+(\S+)$/;
        die "scan.pl: malformed run rule '$l'; want: run <rule> <minBytes> <passes> <pathRegex>\n"
            unless defined $scope;
        my %p = map { $_ => 1 } split(/,/, $passes);
        push @runs, { rule => $rule, min => $min, passes => \%p, scope => $scope };
    } else {
        die "scan.pl: unknown rule kind '$kind' in $rules_path\n";
    }
}
close $rf;

die "scan.pl: $rules_path defines no rules; refusing to run a scan that checks nothing\n"
    unless @sequences || @wordings || @bytes || @runs || @contexts;

# ── Allowlist ──────────────────────────────────────────────────────────────
# <rule>|<exact path>|<value>|<reason>
#
# EXACT path match, and the exempted VALUE must be named. An early iOS version
# matched paths by PREFIX and exempted a whole rule for a whole file, so one
# entry silently covered every constant in that file and in any path that
# merely began with the same characters.
my %allow;
if (defined $allowlist_path && -r $allowlist_path) {
    open(my $af, "<", $allowlist_path) or die "cannot read allowlist $allowlist_path: $!\n";
    my $lineno = 0;
    while (my $l = <$af>) {
        $lineno++;
        chomp $l;
        next if $l =~ /^\s*(#|$)/;
        my @f = split(/\|/, $l, 4);
        if (@f != 4) {
            die "scan.pl: $allowlist_path:$lineno malformed; want <rule>|<exact path>|<value>|<reason>\n";
        }
        s/^\s+|\s+$//g for @f;
        my ($rule, $path, $value, $reason) = @f;
        die "scan.pl: $allowlist_path:$lineno path must be exact, '*' is not accepted\n" if $path eq "*";
        # A COMMIT MESSAGE MUST BE NAMED BY COMMIT AND LINE. Every
        # commit-message record shares the path COMMIT_MSG, so a bare
        # COMMIT_MSG entry would exempt that value in EVERY commit message,
        # past and future — a blanket, not an allowlist. The engine keys a
        # commit-message record as COMMIT_MSG\@<commit8>:<line> (see
        # $allow_path below), so that is the only path an entry can match.
        die "scan.pl: $allowlist_path:$lineno a commit message must be named as COMMIT_MSG\@<commit8>:<line>, never as bare COMMIT_MSG\n"
            if $path eq "COMMIT_MSG";
        die "scan.pl: $allowlist_path:$lineno value must be named, '*' is not accepted\n" if $value eq "*";
        die "scan.pl: $allowlist_path:$lineno needs a reason\n" if $reason eq "";
        $allow{ join("\0", $rule, $path, uc $value) } = 1;
    }
    close $af;
}
sub allowed {
    my ($rule, $path, $value) = @_;
    return exists $allow{ join("\0", $rule, $path, uc $value) };
}


# ── Normalisation ──────────────────────────────────────────────────────────
# Strips the syntax that wraps a byte so the passes below see plain numerals.
sub normalise {
    my ($t) = @_;
    # Swift / Kotlin / Java / C byte constructors and casts.
    $t =~ s/\b(?:UInt8|Int8|Byte|byte|uint8_t|u8|UByte)\s*\(\s*([^()]*?)\s*\)/$1/g;
    # Kotlin: 0xAB.toByte(), 171.toByte(), 0xABu, 171u
    $t =~ s/\.to(?:Byte|UByte|Short|UShort|Int|UInt)\(\)//g;
    $t =~ s/\b(0x[0-9A-Fa-f]+|\d+)[uU][lL]?\b/$1/g;
    $t =~ s/\bubyte\b//gi;
    # Swift/Kotlin numeric underscores inside a hex or decimal numeral.
    $t =~ s/(\d|[A-Fa-f])_(?=[0-9A-Fa-f])/$1/g;
    return $t;
}

# Text with the things that merely LOOK like hex removed, for the bare-hex
# pass only. Without this the pass fires on the date in a doc header, on a
# semantic version, on an object identifier and on every abbreviated git SHA,
# and a gate that fires on those is a gate people learn to pass with
# --no-verify. tools/scanner-tests/pass/ pins every one of these.
sub denoise {
    my ($t) = @_;
    $t =~ s{https?://\S+}{ }g;                       # URLs
    $t =~ s{\b\d{4}-\d{2}-\d{2}\b}{ }g;              # ISO dates
    $t =~ s{\b\d{2}:\d{2}(?::\d{2})?\b}{ }g;         # times
    $t =~ s{\b\d+(?:\.\d+){1,}\b}{ }g;               # versions and dotted OIDs
    $t =~ s{\b(?:ISO|IEC|TR|RFC|BSI|ICAO|NIST|FIPS|SP|API|SDK)[\s\-/]*\d[\d\-.]*}{ }gi;
    $t =~ s{\b[0-9a-f]{7,40}\b}{ }g;                 # git object names
    # A REGULAR EXPRESSION CHARACTER CLASS IS NOT DATA. Ported from the iOS
    # twin, where the shared JSON Schema carries eleven of them. It matters
    # here for a second reason: THIS ENGINE IS ITSELF SCANNED now, by the
    # guardByteRun rule, and it is written in a language made of character
    # classes. Only classes built out of single-character RANGES are removed,
    # so a bracketed byte array and a quoted hex string — which are data — are
    # untouched, and so is dashed hex, whose groups are two characters wide on
    # each side of the dash.
    # tools/scanner-tests/pass/testRun__regex-character-class.txt pins the
    # class; the dashed-hex fire fixture pins the rest.
    $t =~ s{\[\^?(?:[0-9A-Za-z]-[0-9A-Za-z])+[0-9A-Za-z?_\\.\$^-]*\]}{ }g;
    return $t;
}

# Every distinct byte VALUE named anywhere on the line, in any spelling.
# Used by the contextual rules, where position is irrelevant.
sub byte_values {
    my ($t) = @_;
    my %v;
    $v{ hex($1) } = 1 while $t =~ /0x([0-9A-Fa-f]{1,2})(?![0-9A-Fa-f])/g;
    $v{ hex($1) } = 1 while $t =~ /\\x([0-9A-Fa-f]{2})/g;
    while ($t =~ /0o([0-7]{1,3})\b/gi) { my $n = oct("0$1"); $v{$n} = 1 if $n <= 255; }
    while ($t =~ /0b([01]{1,8})\b/gi)  { my $n = oct("0b$1"); $v{$n} = 1 if $n <= 255; }
    $v{ hex($1) } = 1 while $t =~ /["']\s*([0-9A-Fa-f]{2})\s*["']/g;
    $v{ hex($1) } = 1 while $t =~ /(?<![0-9A-Za-z_])([0-9A-Fa-f]{2})(?![0-9A-Za-z_])/g;
    while ($t =~ /(?<![0-9A-Za-z_.])(\d{1,3})(?![0-9A-Za-z_.])/g) { $v{$1} = 1 if $1 <= 255; }
    return \%v;
}

# ── Byte-run extraction ────────────────────────────────────────────────────
# Three independent passes. Each yields runs of canonical uppercase hex.
# Independence is deliberate: a spelling missed by one pass is caught by
# another, and a false positive costs a citation while a miss costs a leak.

# Pass 1 — explicitly prefixed bytes: 0xNN, \xNN, 0oNNN, 0bNNNNNNNN.
sub runs_prefixed {
    my ($t) = @_;
    my (@out, @cur);
    my $tail = 0;
    while ($t =~ /(0x[0-9A-Fa-f]{1,2}(?![0-9A-Fa-f])|\\x[0-9A-Fa-f]{2}|0o[0-7]{1,3}\b|0b[01]{1,8}\b)/gi) {
        my ($tok, $start, $end) = ($1, $-[0], $+[0]);
        my $gap = $tail ? substr($t, $tail, $start - $tail) : "";
        # A run continues across separators only.
        if (@cur && $gap !~ m{^[\s,;\[\]\(\)\{\}<>+.=:"'/\\-]*$}) {
            push @out, join("", @cur) if @cur >= 2;
            @cur = ();
        }
        my $val = token_value($tok);
        if (defined $val && $val <= 255) {
            push @cur, sprintf("%02X", $val);
        } else {
            push @out, join("", @cur) if @cur >= 2;
            @cur = ();
        }
        $tail = $end;
    }
    push @out, join("", @cur) if @cur >= 2;
    return @out;
}

sub token_value {
    my ($tok) = @_;
    return hex($1)      if $tok =~ /^0x([0-9A-Fa-f]+)$/i;
    return hex($1)      if $tok =~ /^\\x([0-9A-Fa-f]+)$/i;
    return oct("0$1")   if $tok =~ /^0o([0-7]+)$/i;
    return oct("0b$1")  if $tok =~ /^0b([01]+)$/i;
    return undef;
}

# Pass 2 — bare hexadecimal: a quoted run, a space-separated run, a
# dash-separated run. The spellings are pinned by
# tools/scanner-tests/fire/testFileIds__quoted-hex.txt,
# __hex-array-spaced.txt and __dashed-hex.txt rather than written out here.
#
# THIS PASS FIRED ON THE ENGLISH LANGUAGE AND THE CORPUS CAUGHT IT. Ordinary
# words are built from the letters a-f far more often than anyone expects, and
# the commonest word in this codebase is one of them. Under a DENYLIST that is
# harmless — a random word does not equal a specific forbidden value — but a
# `run` rule forbids the SHAPE, and a shape matches words. The first run of the
# corpus reported a fixture whose whole job was to stay silent as a card
# constant, out of a word in its own prose.
# tools/scanner-tests/pass/testRun__hex-letter-words.txt names the offenders;
# they are not repeated here, because this file is scanned.
#
# Two requirements answer it, and both are pinned by fixtures:
#   1. the run must be DELIMITED — not sitting inside a longer identifier or
#      word. A word with hex letters in it fails this; a quoted or
#      separator-grouped run passes it.
#   2. the run must LOOK LIKE DATA — it must carry a digit, or a separator
#      between its byte groups, or a quote against it. An all-letter word
#      carries none of the three and is not a finding; every real spelling of a
#      constant carries at least one.
sub runs_bare_hex {
    my ($t) = @_;
    my @out;
    # A long 0x-prefixed literal is data, but the `x` in front of it would fail
    # the delimiter test below. Space-delimit it first.
    $t =~ s/\b0[xX]([0-9A-Fa-f]{3,})\b/ $1 /g;
    # The run must END on a hex group, not on a trailing separator: consuming
    # the space that follows the last group would make the delimiter test look
    # at the first letter of the next word instead.
    while ($t =~ /((?:[0-9A-Fa-f]{2}[\s,\-_:]*)+[0-9A-Fa-f]{2})/g) {
        my ($raw, $start, $end) = ($1, $-[0], $+[0]);
        my $before = $start > 0 ? substr($t, $start - 1, 1) : "";
        my $after  = $end < length($t) ? substr($t, $end, 1) : "";
        # 1. delimited on both sides
        next if $before =~ /[0-9A-Za-z_]/;
        next if $after  =~ /[0-9A-Za-z_]/;
        # 2. looks like data rather than like a word
        my $quoted    = ($before =~ /["'\x60]/ || $after =~ /["'\x60]/) ? 1 : 0;
        my $separated = ($raw =~ /[\s,\-_:]/) ? 1 : 0;
        my $hasdigit  = ($raw =~ /[0-9]/) ? 1 : 0;
        next unless $quoted || $separated || $hasdigit;
        my $joined = $raw;
        $joined =~ s/[^0-9A-Fa-f]//g;
        push @out, uc($joined) if length($joined) >= 4;
    }
    return @out;
}

# Loose pass — every prefixed byte on the line in order, ignoring what sits
# between them. Catches a constant spread across named arguments — a status
# word written as two separately labelled bytes, for instance — where the gap
# carries a label and so breaks the strict run above. The spelling is pinned by
# tools/scanner-tests/fire/testSwOverride__split-status-word.txt.
sub loose_prefixed {
    my ($t) = @_;
    my @out;
    while ($t =~ /(0x[0-9A-Fa-f]{1,2}(?![0-9A-Fa-f])|\\x[0-9A-Fa-f]{2}|0o[0-7]{1,3}\b|0b[01]{1,8}\b)/gi) {
        my $val = token_value($1);
        push @out, sprintf("%02X", $val) if defined $val && $val <= 255;
    }
    return join("", @out);
}

# Loose decimal pass — a single decimal byte sitting where a byte value sits.
# Feeds the rolling window, which is where a constant written ONE BYTE PER LINE
# is reassembled; that spelling is invisible to every strict pass.
#
# DELIBERATELY NARROWER THAN THE iOS TWIN'S, AND THE CORPUS SAYS WHY. That
# version also accepted a numeral after `(` or after `,`, which makes
# `assertEquals(1, list.size)` and `TranscriptEntry(byteArrayOf(3), ...)` into
# byte data. Over a six-line window of ordinary test code that reassembles into
# a five-byte "constant", and a gate that reports those is a gate people learn
# to pass with --no-verify. Here the numeral must follow `=` or `[` and be the
# END of its item, which is what `val hi = 171` looks like and what an assertion
# argument does not. The split-across-lines fixtures pin it.
sub loose_decimal {
    my ($t) = @_;
    my @out;
    while ($t =~ /(?<=[=\[])\s*(\d{1,3})\s*(?=[,\]]|$)/g) {
        my ($n, $start) = ($1, $-[0]);
        # AN ARRAY INDEX IS NOT A BYTE. `entry.command[0]` and `bytes[1]` are
        # everywhere in real code, and over a rolling window they reassemble
        # into constants nobody wrote. A `[` that follows an identifier or a
        # closing bracket is an index; a `[` that follows whitespace or `=`
        # opens a literal.
        my $open = $start;
        $open-- while $open > 0 && substr($t, $open - 1, 1) =~ /\s/;
        if ($open > 0 && substr($t, $open - 1, 1) eq "[") {
            my $before = $open >= 2 ? substr($t, $open - 2, 1) : "";
            next if $before =~ /[0-9A-Za-z_)\]]/;
        }
        push @out, sprintf("%02X", $n) if $n <= 255;
    }
    return join("", @out);
}

# Pass 3 — decimal lists, bracketed or bare. The spellings are pinned by
# tools/scanner-tests/fire/testFileIds__decimal-list.txt and
# __decimal-bare-commas.txt.
# Requires at least two comma-separated numerals, so prose and loop bounds do
# not produce runs. This is the pass whose absence let the wound through.
sub runs_decimal {
    my ($t) = @_;
    my @out;
    while ($t =~ /((?<![0-9A-Za-z_.])\d{1,3}(?:\s*,\s*\d{1,3})+(?![0-9A-Za-z_.]))/g) {
        my @nums = ($1 =~ /(\d{1,3})/g);
        next if grep { $_ > 255 } @nums;
        push @out, join("", map { sprintf("%02X", $_) } @nums);
    }
    return @out;
}

# ── Scan ───────────────────────────────────────────────────────────────────
my $WINDOW = 6;       # lines a split constant may span
my $CITE_SCOPE = 10;  # lines a `spec-cite` marker covers
my $EXIT = 0;
my $RECORDS = 0;

my (@win_prefixed, @win_bare, @win_decimal);
my $win_path = "";
my $cite_until = -1;
my $index = 0;
my %recent;

# AN EXEMPTION COVERS THE SAME WINDOW A REPORT WOULD HAVE COVERED. The engine
# suppresses an in-window duplicate of a REPORTED finding — one constant
# spanning a rolling window is one finding, reported once. An allowlist entry
# answers that one report, so the duplicate that the report used to suppress
# must not surface one line later merely because the report itself was
# silenced. For a file path this changes nothing: the allow key is the path,
# so the duplicate would be exempt anyway. For a commit message — whose allow
# key names one commit and line — this is what keeps entries one-per-finding
# rather than one-per-line-of-the-window, and it makes an exempted finding
# behave exactly as a reported one always has.
sub allowed_here {
    my ($rule, $allow_path, $path, $value) = @_;
    return 0 unless allowed($rule, $allow_path, $value);
    $recent{ join("\0", $path, $rule, $value) } = $index;
    return 1;
}

sub report {
    my ($rule, $origin, $path, $lineno, $text, $needle) = @_;
    my $sig = join("\0", $path, $rule, $needle);
    if (defined $recent{$sig} && $index - $recent{$sig} <= $WINDOW) {
        $recent{$sig} = $index;
        return;
    }
    $recent{$sig} = $index;
    $text =~ s/^\s+//;
    $text = substr($text, 0, 160);
    print "CARD CONSTANT [$rule:$needle] $origin $path:$lineno\n    $text\n";
    $EXIT = 1;
}

while (my $record = <STDIN>) {
    chomp $record;
    my ($origin, $path, $lineno, $text) = split(/\t/, $record, 4);
    next unless defined $text;
    $index++;
    $RECORDS++;

    if ($path ne $win_path) {
        @win_prefixed = (); @win_bare = (); @win_decimal = ();
        %recent = ();
        $cite_until = -1;
        $win_path = $path;
    }

    $cite_until = $index + $CITE_SCOPE if $text =~ /spec-cite/i;
    my $cited = ($index <= $cite_until) ? 1 : 0;

    # THE KEY AN ALLOWLIST ENTRY MUST NAME FOR THIS RECORD. For a file it is
    # the path itself. For a commit message it is COMMIT_MSG@<commit8>:<line>,
    # derived from the record's origin, because every commit message shares
    # the literal path COMMIT_MSG and an entry keyed on that path alone would
    # exempt the named value in every commit message forever. A message is
    # immutable — a prose false positive in one can only ever be answered by
    # an exemption — so the exemption must name the one commit and line it
    # answers, which are as immutable as the text they locate. The emitted
    # PATH stays COMMIT_MSG so rule scopes anchored on it keep matching and
    # the rolling window keeps reassembling a constant split across a
    # message's lines; only the allowlist key is qualified.
    my $allow_path = $path;
    if ($origin =~ /^commit-message\(([0-9a-f]+)\)$/) {
        $allow_path = "COMMIT_MSG\@$1:$lineno";
    }

    my $norm  = normalise($text);
    my $quiet = denoise($norm);

    my @p = runs_prefixed($norm);
    my @b = runs_bare_hex($quiet);
    my @d = runs_decimal($norm);
    my $lp = loose_prefixed($norm);
    my $ld = loose_decimal($norm);

    # Rolling windows, one per pass, so a constant split over several lines is
    # reassembled without three passes contaminating each other. The windows
    # take the LOOSE passes: a line carrying a single byte contributes nothing
    # to a strict run, and one byte per line is exactly how a split constant
    # looks.
    push @win_prefixed, $lp;
    push @win_bare,     join("", @b);
    push @win_decimal,  $ld;
    shift @win_prefixed while @win_prefixed > $WINDOW;
    shift @win_bare     while @win_bare     > $WINDOW;
    shift @win_decimal  while @win_decimal  > $WINDOW;

    my $wp = join("", @win_prefixed);
    my $wb = join("", @win_bare);
    my $wd = join("", @win_decimal);

    my $soup = join("|", @p, @b, @d, $lp, $ld, $wp, $wb, $wd);

    for my $rule (@sequences) {
        next if $rule->{citable} && $cited;
        next if allowed_here($rule->{rule}, $allow_path, $path, $rule->{hex});
        report($rule->{rule}, $origin, $path, $lineno, $text, $rule->{hex})
            if index($soup, $rule->{hex}) >= 0;
    }

    # `wording` — a card-specific meaning written in prose.
    #
    # THE EXEMPTION KEYS ON THE MATCHED TEXT, AND IT USED TO KEY ON THE LITERAL
    # STRING "wording". Every other kind here names the VALUE it found — the hex
    # of a sequence, the reassembled byte set of a context hit, the run itself —
    # so an entry exempts one thing. This kind named the KIND, so a single entry
    # `<rule>|<path>|wording|<reason>` silenced that rule for the whole of that
    # file, for every phrase it could ever match, and it did so while satisfying
    # the allowlist's own "the value must be named" check, because "wording" IS
    # a named value as far as that parser can tell.
    #
    # THAT IS THE EXACT SHAPE THE ALLOWLIST HEADER SAYS WAS REMOVED — "an entry
    # therefore silenced every constant of that class in that file". It was
    # latent: no such entry existed on either platform when this was found. A
    # hole nobody has stepped in is still a hole, and this one was reachable by
    # writing four fields correctly.
    #
    # The matched text is now both the key and the reported value, so an entry
    # exempts the phrase it names and the report tells the reader what to write.
    for my $rule (@wordings) {
        my $re = $rule->{re};
        next unless $text =~ /$re/i;
        # @- / @+ rather than $&, which slows every match in the program.
        my $matched = substr($text, $-[0], $+[0] - $-[0]);
        next if allowed_here($rule->{rule}, $allow_path, $path, $matched);
        report($rule->{rule}, $origin, $path, $lineno, $text, $matched);
    }

    my $values;
    if (@bytes || @contexts) {
        $values = byte_values($norm);
    }

    for my $rule (@bytes) {
        next unless $values->{ $rule->{value} };
        my $ctx = $rule->{context};
        next unless lc($text) =~ /$ctx/;
        next if allowed_here($rule->{rule}, $allow_path, $path, $rule->{hex});
        report($rule->{rule}, $origin, $path, $lineno, $text, $rule->{hex});
    }

    # `context` — a line that BINDS a key reference and carries any byte at
    # all. Names no value, so it fires for any card. Citable, because a
    # specification citation may legitimately show one.
    for my $rule (@contexts) {
        next if $cited;
        next unless %$values;
        my $re = $rule->{re};
        next unless lc($text) =~ /$re/;
        my $named = join("", map { sprintf("%02X", $_) } sort { $a <=> $b } keys %$values);
        next if allowed_here($rule->{rule}, $allow_path, $path, $named);
        report($rule->{rule}, $origin, $path, $lineno, $text, $named);
    }

    # `run` — an unexplained multi-byte literal in a scoped path. The whitelist
    # half of this gate, and the half that needs no card knowledge.
    for my $rule (@runs) {
        next if $cited;
        my $scope = $rule->{scope};
        next unless $path =~ /$scope/;
        my $need = $rule->{min} * 2;
        my @candidates;
        push @candidates, @p, $lp, $wp if $rule->{passes}{prefixed};
        push @candidates, @d, $ld, $wd if $rule->{passes}{decimal};
        push @candidates, @b, $wb      if $rule->{passes}{barehex};
        for my $run (@candidates) {
            next unless defined $run && length($run) >= $need;
            # A RUN OF ONE REPEATED BYTE IS NOT A CONSTANT — an all-zero or
            # all-ones run of any length. In real source those are bit masks,
            # padding, cleared
            # buffers and zero-filled test arguments, and they arrive by the
            # dozen. THIS IS A DELIBERATE HOLE, STATED RATHER THAN HIDDEN: a
            # card whose file identifier is a single repeated byte would not be
            # caught by this rule. The `context` rules and any private denylist
            # still see it, and the noise this removes is what would otherwise
            # make the whole gate unusable.
            next if $run =~ /^(..)\1*$/;
            next if allowed_here($rule->{rule}, $allow_path, $path, $run);
            report($rule->{rule}, $origin, $path, $lineno, $text, $run);
            last;
        }
    }
}

# THE SANITY FLOOR, AND IT IS THE WHOLE OF WHY THIS BLOCK EXISTS.
# A scanner that reads zero records reports zero findings and exits 0, which is
# indistinguishable from a clean tree. That is exactly how the iOS deprecation
# gate shipped green while checking nothing. The caller states how many records
# it expects to have produced; if fewer arrived, the scan did not happen and
# this is a hard failure, never a pass.
my $floor = $ENV{SCAN_RECORD_FLOOR};
if (defined $floor && $floor =~ /^\d+$/ && $RECORDS < $floor) {
    print STDERR "scan.pl: FAIL-CLOSED — read $RECORDS records, expected at least $floor.\n";
    print STDERR "scan.pl: a scan that read nothing is not a clean scan.\n";
    exit 2;
}

exit($EXIT);
