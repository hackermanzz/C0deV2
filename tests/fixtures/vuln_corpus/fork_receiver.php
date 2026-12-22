<?php
// The class of $store is unknown, so each project method of that name is a candidate.
class Corpus_Store {
    public function corpus_drop($name) {
        unlink('/srv/store/' . $name); // expect: path_traversal
    }
    public function corpus_label() {
        return $_GET['label'];
    }
}

function corpus_store_action($store) {
    $store->corpus_drop($_POST['name']);
    echo $store->corpus_label(); // expect: xss
}
