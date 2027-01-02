package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHungLifecycleEndsTheProcess(t *testing.T) {
	previousDirectory, previousEnd := workingDirectory, endHungProcess
	t.Cleanup(func() { workingDirectory, endHungProcess = previousDirectory, previousEnd })
	workingDirectory = t.TempDir()
	ended := make(chan string, 1)
	endHungProcess = func(message string) { ended <- message }

	require.NoError(t, saveStartOptions("somebody", startOptions{WasRunning: true, OOMMemoryLimit: 7}))
	watchLifecycle("somebody", "start", 10*time.Millisecond, false)
	select {
	case message := <-ended:
		require.Contains(t, message, "the start of the core has not ended")
	case <-time.After(5 * time.Second):
		t.Fatal("the process was left alone")
	}
	options, err := loadStartOptions("somebody")
	require.NoError(t, err)
	require.Equal(t, startOptions{WasRunning: true, Hung: true, OOMMemoryLimit: 7}, options, "brought back once more")

	// What ends in time is left alone.
	done := watchLifecycle("somebody", "start", 30*time.Millisecond, false)
	done()
	select {
	case <-ended:
		t.Fatal("it had ended in time")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestHungLifecycleIsBroughtBackOnce(t *testing.T) {
	previousDirectory := workingDirectory
	t.Cleanup(func() { workingDirectory = previousDirectory })
	workingDirectory = t.TempDir()
	running := func() bool {
		options, err := loadStartOptions("somebody")
		require.NoError(t, err)
		return options.WasRunning
	}
	require.NoError(t, saveStartOptions("somebody", startOptions{WasRunning: true}))
	require.NoError(t, settleHungLifecycle("somebody", false))
	require.True(t, running(), "the first time")
	require.NoError(t, settleHungLifecycle("somebody", false))
	require.False(t, running(), "not for ever")

	require.NoError(t, saveStartOptions("somebody", startOptions{WasRunning: true}))
	require.NoError(t, settleHungLifecycle("somebody", true))
	require.False(t, running(), "a stop that hung is a stop")
}
