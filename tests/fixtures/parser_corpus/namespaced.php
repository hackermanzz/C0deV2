<?php
namespace Studio\Catalog;

function Shade() {
    return 'indigo';
}

function Sample() {
    return \Studio\Catalog\Shade();
}

echo Sample();
