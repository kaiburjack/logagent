#!/usr/bin/perl
# A container's log for the chaos drill: numbered JSON lines on stdout (and
# stderr at ERATE), each instance of the container a run of its own, and a
# ledger on the node -- /ledger/<run>, a hostPath -- that says how far every
# run got. The ledger is what the check compares Elasticsearch with: it
# outlives the pod, the container's log files and the agent.
#
#   RATE=100 ERATE=5      stdout and stderr lines a second
#   LIFE_LO/LIFE_HI=s     end after a life in [LO, HI] seconds: exit 3 after
#                         the last line, a SIGKILL of the generator, or a last
#                         line with no newline and exit 4 -- the three ways a
#                         container dies mid-flight
#   TOTAL=n               end after n stdout lines, exit 0 (a Job's pod)
#   LONG_EVERY=500        every so many lines is 40000 bytes, which the
#                         runtime writes as three partial (P) records
#
# The ledger line is "<run> <state> <last seq> <unix time>", rewritten every
# second and at the end: state "run" while it lives (a lower bound, for a run
# killed from outside), "end" after a stop, "crash", "kill" or "partial"
# after a planned death. A file named STOP in the ledger directory ends the
# writing but not the container, whose log files the check then reads. Without Time::HiRes (perl-base has none) the pace is a
# tenth of the rate every tenth of a second, re-counted each second.
use strict;
use warnings;
use POSIX ();

my $rate  = $ENV{RATE}  // 100;
my $erate = $ENV{ERATE} // 0;
my $lo    = $ENV{LIFE_LO} // 0;
my $hi    = $ENV{LIFE_HI} // 0;
my $total = $ENV{TOTAL} // 0;
my $long  = $ENV{LONG_EVERY} || 500;
my $dir   = $ENV{LEDGER} // '/ledger';
my $pod   = $ENV{POD_NAME} // $ENV{HOSTNAME} // 'pod';
my $ctr   = $ENV{CONTAINER} // 'gen';

# As PID 1 a process ignores the signals it has no handler for, SIGKILL from
# inside the namespace included: the generator is a child, and this parent
# passes SIGTERM on and leaves the way the child ended.
if ($$ == 1) {
    my $child = fork();
    die "fork: $!" unless defined $child;
    if ($child) {
        $SIG{TERM} = sub { kill 'TERM', $child };
        $SIG{INT}  = sub { kill 'TERM', $child };
        while (waitpid($child, 0) < 0) { }
        my $st = $?;
        POSIX::_exit(($st & 127) ? 128 + ($st & 127) : $st >> 8);
    }
}

$| = 1;
select(STDERR); $| = 1; select(STDOUT);
srand($$ ^ time);
my $run = sprintf('%s-%s-%x-%04x', $pod, $ctr, time, int(rand(65536)));
my %seq = (o => 0, e => 0);
my $pad = join('', map { chr(97 + $_ % 26) } 0 .. 41000);

sub line {
    my ($s) = @_;
    my $n   = ++$seq{$s};
    my $len = $n % $long == 0 ? 40000 : ($n * 7919) % 300;
    return sprintf('{"msg":"chaos","run":"%s-%s","seq":%d,"len":%d,"pad":"%s"}',
                   $run, $s, $n, $len, substr($pad, $n % 1000, $len));
}

sub ledger {
    my ($state) = @_;
    for my $s ('o', 'e') {
        next if $s eq 'e' && !$erate;
        my $f = "$dir/$run-$s";
        if (open(my $fh, '>', "$f.tmp")) {
            print $fh "$run-$s $state $seq{$s} ", time, "\n";
            close($fh);
            rename("$f.tmp", $f);
        }
    }
}

my $stop = 0;
$SIG{TERM} = sub { $stop = 1 };
$SIG{INT}  = sub { $stop = 1 };

my $deadline = $hi ? time + $lo + int(rand($hi - $lo + 1)) : 0;
my ($owe_o, $owe_e) = (0, 0);
ledger('run');
while (!$stop) {
    my $sec = time;
    for my $tenth (0 .. 9) {
        last if $stop;
        $owe_o += $rate / 10;
        $owe_e += $erate / 10;
        while ($owe_o >= 1) {
            print STDOUT line('o'), "\n";
            $owe_o--;
            if ($total && $seq{o} >= $total) {
                ledger('end');
                exit 0;
            }
        }
        while ($owe_e >= 1) {
            print STDERR line('e'), "\n";
            $owe_e--;
        }
        select(undef, undef, undef, 0.1);
        last if time != $sec;
    }
    ledger('run');
    if (-e "$dir/STOP") {
        ledger('end');
        select(undef, undef, undef, 1) until $stop;
        exit 0;
    }
    if ($deadline && time >= $deadline) {
        my $how = int(rand(3));
        if ($how == 0) {
            ledger('crash');
            exit 3;
        }
        if ($how == 1) {
            ledger('kill');
            kill 'KILL', $$;
        }
        my $last = line('o');
        ledger('partial');
        print STDOUT $last;
        POSIX::_exit(4);
    }
}
ledger('end');
exit 0;
