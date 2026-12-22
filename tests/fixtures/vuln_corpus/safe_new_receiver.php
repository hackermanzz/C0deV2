<?php
// expect-none
// Corpus_Raw_View has the same method name, but `new` shows that it is not the receiver.
class Corpus_Raw_View {
    public function corpus_paint($text) {
        echo $text;
    }
}

class Corpus_Escaped_View {
    public function corpus_paint($text) {
        echo esc_html($text);
    }
}

$view = new Corpus_Escaped_View();
$view->corpus_paint($_GET['text']);
