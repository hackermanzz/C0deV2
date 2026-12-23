<?php
class Db
{
    private $host;
    private $user;
    private $pass;
    private $name;
    public $link;

    public function __construct($host, $user, $pass, $name)
    {
        $this->host = $host;
        $this->user = $user;
        $this->pass = $pass;
        $this->name = $name;
        $this->link = new mysqli($this->host, $this->user, $this->pass, $this->name);
    }
}
