<?php
// `new` gives the class of $runner, so only Corpus_Shell_Runner is followed.
class Corpus_Shell_Runner {
    public function corpus_launch($command) {
        system('run ' . $command); // expect: cmdi
    }
}

$runner = new Corpus_Shell_Runner();
$runner->corpus_launch($_POST['command']);
